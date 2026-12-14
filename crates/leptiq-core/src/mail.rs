//! Outbound mail through the `[smtp]` relay, shared by core (invites) and
//! products (alias verification and forwarding).

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::header::ContentType,
    transport::smtp::authentication::Credentials,
};

use crate::app::AppState;

/// The configured relay, or `None` when `smtp.host` is empty.
pub fn transport(state: &AppState) -> Option<AsyncSmtpTransport<Tokio1Executor>> {
    let c = &state.config.smtp;
    if c.host.is_empty() {
        return None;
    }
    let builder = match c.security.as_str() {
        "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(&c.host).ok()?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&c.host),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&c.host).ok()?,
    };
    let builder = builder.port(c.port);
    let builder = if c.username.is_empty() {
        builder
    } else {
        builder.credentials(Credentials::new(c.username.clone(), c.password.clone()))
    };
    Some(builder.build())
}

/// Why a message was not sent.
#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error("no SMTP relay is configured (set [smtp] host)")]
    NoRelay,
    #[error("invalid address: {0}")]
    Address(String),
    #[error("could not send: {0}")]
    Send(String),
}

/// Sends a plain-text message from `smtp.from`.
pub async fn send_text(
    state: &AppState,
    to: &str,
    subject: &str,
    body: String,
) -> Result<(), MailError> {
    let t = transport(state).ok_or(MailError::NoRelay)?;
    let from = state
        .config
        .smtp
        .from
        .parse()
        .map_err(|_| MailError::Address(state.config.smtp.from.clone()))?;
    let to_addr = to.parse().map_err(|_| MailError::Address(to.to_string()))?;
    let msg = Message::builder()
        .from(from)
        .to(to_addr)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body)
        .map_err(|e| MailError::Send(e.to_string()))?;
    t.send(msg)
        .await
        .map_err(|e| MailError::Send(e.to_string()))?;
    Ok(())
}
