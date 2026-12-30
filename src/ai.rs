// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! ZeroAI: тонкий клиент к локальному inference-серверу
//! (ROADMAP-v2.md §8, v2.0 wave-1). Модель живёт вне браузера — Ollama,
//! llama.cpp, vLLM; здесь только стандартный клиент.
//!
//! Протокол — OpenAI-совместимый HTTP (§8.5: прагматичный выбор).
//! Только пассивный inference (§8.4): текст на входе, текст на выходе.
//! Tool-calling в запросе нет и не будет, пока не решена проблема
//! prompt injection, — «модель видит X» отделено от «модель может делать Y»
//! тем, что делать Y она не может вовсе.
//!
//! Egress-контроль (§8.3): в запрос попадает ровно то, что вызывающий
//! положил в [`PromptBuilder`] поименованными сегментами, —
//! [`PromptBuilder::build`] показывает это перед отправкой, и другого
//! канала у приложения нет: ни соседних вкладок, ни хранилища клиент
//! подмешать не может.
//!
//! Лимит по токенам (§8.3) работает как fuel в ZeroWasm: сначала оценка,
//! потом сверка с фактическим `usage` ответа.

use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::capability::{CapabilityKind, Permissions};
use crate::webbridge::{self, BridgeError, ParsedUrl};

/// Inference может думать дольше обычной загрузки.
const TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Error)]
pub enum AiError {
    #[error("capability ai.infer was not granted")]
    Denied,
    #[error("token budget exceeded")]
    BudgetExceeded,
    #[error("empty prompt")]
    EmptyPrompt,
    #[error("network: {0}")]
    Io(#[from] std::io::Error),
    #[error("the inference server answered {0}")]
    HttpStatus(u16),
    #[error("the inference server replied nonsense: {0}")]
    BadReply(&'static str),
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(&'static str),
}

type Result<T> = std::result::Result<T, AiError>;

impl From<BridgeError> for AiError {
    fn from(error: BridgeError) -> Self {
        match error {
            BridgeError::Io(inner) => Self::Io(inner),
            BridgeError::HttpStatus(status) => Self::HttpStatus(status),
            BridgeError::TooLarge => Self::BadReply("reply too large"),
            BridgeError::Truncated => Self::BadReply("reply was cut short"),
            BridgeError::InvalidUrl(reason) => Self::InvalidEndpoint(reason),
            _ => Self::BadReply("bad reply"),
        }
    }
}

/// Одно сообщение в запросе. Роли — `system` и `user`; `assistant` клиент
/// не отправляет никогда.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub role: String,
    pub content: String,
}

/// Собирает запрос из явно названных частей (§8.3).
#[derive(Debug, Clone, Default)]
pub struct PromptBuilder {
    system: Option<String>,
    segments: Vec<(String, String)>,
}

impl PromptBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn system(mut self, text: impl Into<String>) -> Self {
        self.system = Some(text.into());
        self
    }

    /// Добавляет сегмент с именем: оно попадёт в запрос как заголовок
    /// `[имя]`, чтобы модель (и пользователь) видели, чьи это данные.
    pub fn segment(mut self, label: impl Into<String>, text: impl Into<String>) -> Self {
        self.segments.push((label.into(), text.into()));
        self
    }

    /// Ровно то, что уйдёт на сервер. Пустой список — пустой запрос.
    pub fn build(&self) -> Vec<Message> {
        let mut messages = Vec::new();
        if let Some(system) = &self.system {
            if !system.is_empty() {
                messages.push(Message {
                    role: "system".into(),
                    content: system.clone(),
                });
            }
        }
        if !self.segments.is_empty() {
            let content = self
                .segments
                .iter()
                .map(|(label, text)| format!("[{label}]\n{text}"))
                .collect::<Vec<_>>()
                .join("\n\n");
            messages.push(Message {
                role: "user".into(),
                content,
            });
        }
        messages
    }
}

/// Оценка токенов без модели: ~4 байта UTF-8 на токен. Точная цифра
/// приходит потом в `usage` ответа и сверяется в [`TokenBudget`].
pub fn estimate_tokens(text: &str) -> u64 {
    (text.len() as u64).div_ceil(4)
}

/// Бюджет токенов из разрешения `ai.infer` (§8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBudget {
    limit: u64,
    used: u64,
}

impl TokenBudget {
    /// Из выданного разрешения; `None`, если `ai.infer` не выдано.
    pub fn from_permissions(permissions: &Permissions) -> Option<Self> {
        permissions
            .ai_token_budget()
            .map(|limit| Self { limit, used: 0 })
    }

    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    fn charge(&mut self, tokens: u64) -> Result<()> {
        if tokens > self.remaining() {
            return Err(AiError::BudgetExceeded);
        }
        self.used += tokens;
        Ok(())
    }

    fn refund(&mut self, charged: u64) {
        self.used = self.used.saturating_sub(charged);
    }

    /// Оценка заменяется фактическим расходом из ответа.
    fn settle(&mut self, charged: u64, actual: u64) {
        self.used = self.used.saturating_sub(charged).saturating_add(actual);
    }
}

/// Клиент одного локального сервера. Эндпоинт — как в OpenAI-совместимых
/// серверах: `http://127.0.0.1:11434/v1` (Ollama), к пути добавится
/// `/chat/completions`.
pub struct AiClient {
    endpoint: String,
    model: String,
}

impl AiClient {
    pub fn new(endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            model: model.into(),
        }
    }

    /// Один пассивный запрос: проверяет разрешение и бюджет, отправляет
    /// [`PromptBuilder::build`], возвращает текст ответа.
    pub async fn complete(
        &self,
        permissions: &Permissions,
        budget: &mut TokenBudget,
        prompt: &PromptBuilder,
    ) -> Result<String> {
        if !permissions.check(CapabilityKind::AiInfer) {
            return Err(AiError::Denied);
        }
        let messages = prompt.build();
        if messages.is_empty() {
            return Err(AiError::EmptyPrompt);
        }
        let estimated: u64 = messages
            .iter()
            .map(|message| estimate_tokens(&message.content))
            .sum();
        budget.charge(estimated)?;

        let message_values: Vec<serde_json::Value> = messages
            .iter()
            .map(|message| {
                serde_json::json!({
                    "role": message.role,
                    "content": message.content,
                })
            })
            .collect();
        let body = serde_json::json!({
            "model": self.model,
            "messages": message_values,
            "stream": false,
        })
        .to_string();

        let reply = match timeout(TIMEOUT, self.post(&body)).await {
            Ok(result) => result,
            Err(_) => Err(AiError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the inference server took too long",
            ))),
        };
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                budget.refund(estimated);
                return Err(error);
            }
        };
        let value: serde_json::Value =
            serde_json::from_str(&reply).map_err(|_| AiError::BadReply("not JSON"))?;
        let content = value
            .pointer("/choices/0/message/content")
            .and_then(serde_json::Value::as_str)
            .ok_or(AiError::BadReply("no content in the reply"))?
            .to_owned();
        let actual = value
            .pointer("/usage/total_tokens")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(estimated);
        budget.settle(estimated, actual);
        Ok(content)
    }

    async fn post(&self, body: &str) -> Result<String> {
        let mut url = ParsedUrl::parse(&self.endpoint)?;
        let prefix = url
            .target
            .split('?')
            .next()
            .unwrap_or("/")
            .trim_end_matches('/');
        url.target = format!("{prefix}/chat/completions");
        let tcp = TcpStream::connect((url.host.as_str(), url.port)).await?;
        if url.https {
            let name = rustls::pki_types::ServerName::try_from(url.host.clone())
                .map_err(|_| AiError::InvalidEndpoint("bad host name"))?;
            let stream = webbridge::tls_connector()?.connect(name, tcp).await?;
            exchange(stream, &url, body).await
        } else {
            exchange(tcp, &url, body).await
        }
    }
}

async fn exchange<S>(stream: S, url: &ParsedUrl, body: &str) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = BufReader::new(stream);
    let request = format!(
        "POST {} HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\naccept: application/json\r\nconnection: close\r\n\r\n{}",
        url.target,
        url.host_header,
        body.len(),
        body
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut status_line = String::new();
    webbridge::read_line_capped(&mut stream, &mut status_line).await?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|word| word.parse().ok())
        .ok_or(AiError::BadReply("status line"))?;
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        webbridge::read_line_capped(&mut stream, &mut line).await?;
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    if status != 200 {
        return Err(AiError::HttpStatus(status));
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let bytes = webbridge::read_body(
        &mut stream,
        header("transfer-encoding"),
        header("content-length"),
    )
    .await?;
    String::from_utf8(bytes).map_err(|_| AiError::BadReply("reply is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Capability, Permissions, DEFAULT_AI_TOKEN_BUDGET};
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;

    fn granted() -> Permissions {
        let mut permissions = Permissions::new("app");
        permissions
            .grant(Capability::AiInfer { token_budget: 1000 })
            .unwrap();
        permissions
    }

    /// Сервер, который один раз отвечает заготовленным HTTP и запоминает
    /// пришедший запрос целиком.
    async fn serve_once(
        response: String,
    ) -> (u16, Arc<Mutex<String>>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(String::new()));
        let seen_in_task = seen.clone();
        let handle = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match timeout(Duration::from_secs(5), socket.read(&mut buf)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        raw.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&raw);
                        if let Some(head_end) = text.find("\r\n\r\n") {
                            let length: usize = text[..head_end]
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    (name.trim().eq_ignore_ascii_case("content-length"))
                                        .then(|| value.trim().parse().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if raw.len() >= head_end + 4 + length {
                                break;
                            }
                        }
                    }
                    Ok(Err(_)) => break,
                }
            }
            *seen_in_task.lock().unwrap() = String::from_utf8_lossy(&raw).into_owned();
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.flush().await;
        });
        (port, seen, handle)
    }

    fn http_ok(json: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            json.len(),
            json
        )
    }

    #[test]
    fn prompt_is_only_declared_segments() {
        let prompt = PromptBuilder::new()
            .system("Отвечай кратко")
            .segment("page", "текст страницы")
            .segment("question", "что здесь главное?");
        let messages = prompt.build();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].role, "system");
        assert_eq!(messages[1].role, "user");
        assert_eq!(
            messages[1].content,
            "[page]\nтекст страницы\n\n[question]\nчто здесь главное?"
        );
        assert!(PromptBuilder::new().build().is_empty());
    }

    #[test]
    fn token_estimate_rounds_up() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(estimate_tokens("привет"), 3);
    }

    #[tokio::test]
    async fn complete_sends_declared_prompt_and_settles_usage() {
        let reply = r#"{"choices":[{"message":{"role":"assistant","content":"Привет!"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#;
        let (port, seen, server) = serve_once(http_ok(reply)).await;
        let client = AiClient::new(format!("http://127.0.0.1:{port}/v1"), "local");
        let permissions = granted();
        let mut budget = TokenBudget::from_permissions(&permissions).unwrap();
        let prompt = PromptBuilder::new()
            .system("Отвечай кратко")
            .segment("page", "текст страницы");
        let answer = client
            .complete(&permissions, &mut budget, &prompt)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(answer, "Привет!");
        let request = seen.lock().unwrap().clone();
        assert!(
            request.starts_with("POST /v1/chat/completions"),
            "{request}"
        );
        assert!(request.contains("Отвечай кратко"), "{request}");
        assert!(request.contains("[page]"), "{request}");
        assert!(request.contains("текст страницы"), "{request}");
        assert!(!request.contains("tools"), "{request}");
        // Оценка (2 сообщения) заменена фактическими 15 токенами.
        assert_eq!(budget.used(), 15);
        assert_eq!(budget.remaining(), 1000 - 15);
    }

    #[tokio::test]
    async fn denied_without_capability_before_any_network() {
        let client = AiClient::new("http://127.0.0.1:1/v1", "local");
        let permissions = Permissions::new("app");
        assert!(TokenBudget::from_permissions(&permissions).is_none());
        let mut budget = TokenBudget {
            limit: DEFAULT_AI_TOKEN_BUDGET,
            used: 0,
        };
        let prompt = PromptBuilder::new().segment("q", "привет");
        let error = client
            .complete(&permissions, &mut budget, &prompt)
            .await
            .unwrap_err();
        assert!(matches!(error, AiError::Denied), "{error:?}");
    }

    #[tokio::test]
    async fn budget_blocks_before_any_network() {
        let client = AiClient::new("http://127.0.0.1:1/v1", "local");
        let mut permissions = Permissions::new("app");
        permissions
            .grant(Capability::AiInfer { token_budget: 1 })
            .unwrap();
        let mut budget = TokenBudget::from_permissions(&permissions).unwrap();
        let prompt = PromptBuilder::new()
            .segment("page", "длинный текст страницы, точно больше одного токена");
        let error = client
            .complete(&permissions, &mut budget, &prompt)
            .await
            .unwrap_err();
        assert!(matches!(error, AiError::BudgetExceeded), "{error:?}");
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn http_error_refunds_the_estimate() {
        let (port, _seen, server) =
            serve_once("HTTP/1.1 500 Err\r\ncontent-length: 0\r\n\r\n".to_owned()).await;
        let client = AiClient::new(format!("http://127.0.0.1:{port}/v1"), "local");
        let permissions = granted();
        let mut budget = TokenBudget::from_permissions(&permissions).unwrap();
        let prompt = PromptBuilder::new().segment("q", "привет");
        let error = client
            .complete(&permissions, &mut budget, &prompt)
            .await
            .unwrap_err();
        server.await.unwrap();
        assert!(matches!(error, AiError::HttpStatus(500)), "{error:?}");
        assert_eq!(budget.used(), 0);
    }
}
