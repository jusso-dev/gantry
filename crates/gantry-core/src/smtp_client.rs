//! A small SMTP client (RFC 5321) for the mail gateway and for notifications.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{CoreError, CoreResult};
use crate::tls_client::tls_connector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the mail server may take over a finished message. RFC 5321 (4.5.3.2.6) asks for ten
/// minutes, because giving up on a server that then accepts it means the message is sent again. The
/// sender is waiting for Gantry in the same way, so some of that is left for scanning.
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(7 * 60);
const MAX_REPLY_LINE_BYTES: u64 = 4096;
const MAX_REPLY_LINES: usize = 100;

/// A connection in either direction, encrypted or not.
pub trait MailStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> MailStream for T {}

/// The mail server answered with an error status.
#[derive(Debug)]
pub struct SmtpRefusal {
    pub stage: &'static str,
    pub code: u16,
    pub text: String,
}

impl SmtpRefusal {
    /// Whether the message, its sender, or the recipient is refused for good. Any other refusal,
    /// such as a server that insists on encryption (`530`), is for an administrator to solve, and
    /// the mail should be sent again.
    pub fn is_final(&self) -> bool {
        (500..600).contains(&self.code)
            && self.code != 530
            && !matches!(self.stage, "EHLO" | "STARTTLS")
    }
}

impl std::fmt::Display for SmtpRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the mail server refused {}: {}", self.stage, self.text)
    }
}

impl std::error::Error for SmtpRefusal {}

/// Where mail goes, and whether it has to be encrypted on the way.
#[derive(Clone)]
pub struct MailServer {
    address: String,
    tls: Option<(TlsConnector, ServerName<'static>)>,
}

// TRUSTED: shows the address and whether mail is encrypted, in place of the TLS settings, which have no Debug; never called by verified directional/SSRF predicates.
impl std::fmt::Debug for MailServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (encrypted: {})", self.address, self.is_encrypted())
    }
}

impl MailServer {
    /// A mail server at `address` (`host:port`), spoken to without encryption.
    pub fn plain(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            tls: None,
        }
    }

    /// A mail server at `address` (`host:port`) that gets nothing before the connection is encrypted
    /// and it has shown a certificate for that host. `ca_pem` has the authorities to trust instead
    /// of the public ones.
    pub fn encrypted(address: impl Into<String>, ca_pem: Option<&str>) -> CoreResult<Self> {
        let address = address.into();
        let host = address.rsplit_once(':').map_or(&*address, |(host, _)| host);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let name = ServerName::try_from(host.to_string()).map_err(|_| {
            CoreError::InvalidInput(format!("'{address}' does not name a mail server"))
        })?;
        Ok(Self {
            tls: Some((tls_connector(ca_pem)?, name)),
            address,
        })
    }

    /// Like `encrypted`, with the authorities to trust in the file `ca_path`.
    pub fn encrypted_with(address: impl Into<String>, ca_path: Option<&Path>) -> Result<Self> {
        let ca_pem = ca_path
            .map(|path| {
                std::fs::read_to_string(path)
                    .with_context(|| format!("could not read {}", path.display()))
            })
            .transpose()?;
        Ok(Self::encrypted(address, ca_pem.as_deref())?)
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn is_encrypted(&self) -> bool {
        self.tls.is_some()
    }

    /// Connect, and get to where a message can be sent.
    pub async fn connect(&self) -> Result<SmtpClient> {
        let address = &self.address;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
            .await
            .with_context(|| format!("the mail server {address} did not answer in time"))?
            .with_context(|| format!("could not connect to the mail server {address}"))?;
        let mut client = SmtpClient::new(tcp);
        let (code, greeting) = client.reply(IO_TIMEOUT).await?;
        if code != 220 {
            bail!("the mail server {address} does not take mail now: {greeting}");
        }
        let offered = client.command("EHLO", "EHLO gantry.local", &[250]).await?;
        let Some((connector, name)) = &self.tls else {
            return Ok(client);
        };

        let has_starttls = offered
            .lines()
            .any(|line| line.trim().eq_ignore_ascii_case("STARTTLS"));
        ensure!(
            has_starttls,
            "the mail server {address} does not offer encryption (STARTTLS), so it gets no mail"
        );
        client.command("STARTTLS", "STARTTLS", &[220]).await?;
        // Anything that is already here was not encrypted, and could be from somebody in between.
        ensure!(
            client.stream.buffer().is_empty(),
            "the mail server {address} sent more before the encryption started"
        );
        let handshake = connector.connect(name.clone(), client.stream.into_inner());
        let encrypted = tokio::time::timeout(CONNECT_TIMEOUT, handshake)
            .await
            .with_context(|| format!("the mail server {address} did not start encryption in time"))?
            .with_context(|| format!("no trusted encryption with the mail server {address}"))?;
        let mut client = SmtpClient::new(encrypted);
        client.command("EHLO", "EHLO gantry.local", &[250]).await?;
        Ok(client)
    }
}

/// A conversation with a mail server.
pub struct SmtpClient {
    stream: BufReader<Box<dyn MailStream>>,
}

impl SmtpClient {
    fn new(stream: impl MailStream + 'static) -> Self {
        Self {
            stream: BufReader::new(Box::new(stream)),
        }
    }

    /// Read a whole reply, and return its code and its text without the codes.
    async fn reply(&mut self, wait: Duration) -> Result<(u16, String)> {
        let mut text = String::new();
        for _ in 0..MAX_REPLY_LINES {
            let mut line = Vec::new();
            let mut limited = (&mut self.stream).take(MAX_REPLY_LINE_BYTES);
            tokio::time::timeout(wait, limited.read_until(b'\n', &mut line))
                .await
                .context("the mail server did not reply in time")??;
            ensure!(
                line.ends_with(b"\n"),
                "the mail server closed the connection unexpectedly"
            );
            let line = String::from_utf8_lossy(&line);
            if !text.is_empty() {
                text.push('\n');
            }
            text.extend(line.chars().skip(4).filter(|c| !c.is_control()));
            // Every line but the last has a hyphen after the code.
            if line.as_bytes().get(3) != Some(&b'-') {
                let code = line.get(..3).and_then(|code| code.parse().ok());
                return Ok((code.unwrap_or(0), text));
            }
        }
        bail!("the mail server does not stop replying")
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        // In pieces, so that a large message has as long as it needs while it is getting through.
        for piece in bytes.chunks(64 * 1024) {
            tokio::time::timeout(IO_TIMEOUT, self.stream.write_all(piece))
                .await
                .context("the mail server stopped reading")??;
        }
        tokio::time::timeout(IO_TIMEOUT, self.stream.flush())
            .await
            .context("the mail server stopped reading")??;
        Ok(())
    }

    async fn command(
        &mut self,
        stage: &'static str,
        line: &str,
        accepted: &[u16],
    ) -> Result<String> {
        self.write(format!("{line}\r\n").as_bytes()).await?;
        self.answer(stage, accepted, IO_TIMEOUT).await
    }

    async fn answer(
        &mut self,
        stage: &'static str,
        accepted: &[u16],
        wait: Duration,
    ) -> Result<String> {
        let (code, text) = self.reply(wait).await?;
        if !accepted.contains(&code) {
            let text = format!("{code} {}", text.replace('\n', " "));
            bail!(SmtpRefusal {
                stage,
                code,
                text: text.chars().take(300).collect()
            });
        }
        Ok(text)
    }

    pub async fn sender(&mut self, address: &str) -> Result<()> {
        let line = format!("MAIL FROM:<{address}>");
        self.command("MAIL FROM", &line, &[250]).await.map(drop)
    }

    pub async fn recipient(&mut self, address: &str) -> Result<()> {
        let line = format!("RCPT TO:<{address}>");
        self.command("RCPT TO", &line, &[250, 251]).await.map(drop)
    }

    /// Send the message itself, with RFC 5321 dot-stuffing, on bytes so 8-bit content is passed on
    /// unchanged.
    pub async fn message(&mut self, message: &[u8]) -> Result<()> {
        self.command("DATA", "DATA", &[354]).await?;
        let content = message.strip_suffix(b"\n").unwrap_or(message);
        let mut stuffed = Vec::with_capacity(message.len() + 64);
        for line in content.split(|&b| b == b'\n') {
            if line.starts_with(b".") {
                stuffed.push(b'.');
            }
            stuffed.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
            stuffed.extend_from_slice(b"\r\n");
        }
        stuffed.extend_from_slice(b".\r\n");
        self.write(&stuffed).await?;
        self.answer("the message", &[250], ACCEPT_TIMEOUT)
            .await
            .map(drop)
    }

    pub async fn quit(mut self) {
        let _ = self.write(b"QUIT\r\n").await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A server that answers with `replies` in turn, and returns what it was told.
    async fn scripted(
        replies: &'static [&'static str],
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let told = tokio::spawn(async move {
            let mut stream = BufReader::new(listener.accept().await.unwrap().0);
            let mut told = String::new();
            for reply in replies {
                stream.write_all(reply.as_bytes()).await.unwrap();
                let is_mail = reply.starts_with("354");
                while stream.read_line(&mut told).await.unwrap() > 0 {
                    if !is_mail || told.ends_with("\r\n.\r\n") {
                        break;
                    }
                }
            }
            told
        });
        (address, told)
    }

    #[tokio::test]
    async fn a_message_arrives_as_it_was_written() {
        let (address, told) = scripted(&[
            "220 hi\r\n",
            "250-hi\r\n250 STARTTLS\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "354 go\r\n",
            "250 ok\r\n",
        ])
        .await;
        let mut client = MailServer::plain(address).connect().await.unwrap();
        client.sender("a@x.test").await.unwrap();
        client.recipient("b@y.test").await.unwrap();
        client.message(b"X: y\r\n\r\n.\n..b\r\nend").await.unwrap();
        client.quit().await;
        assert_eq!(
            told.await.unwrap(),
            "EHLO gantry.local\r\nMAIL FROM:<a@x.test>\r\nRCPT TO:<b@y.test>\r\nDATA\r\n\
             X: y\r\n\r\n..\r\n...b\r\nend\r\n.\r\nQUIT\r\n"
        );
    }

    #[tokio::test]
    async fn a_refusal_says_what_was_refused_and_whether_for_good() {
        for (reply, stage, is_final) in [
            (
                "550-5.1.8 not\r\n550 5.1.8 you\x1b[2J\r\n",
                "MAIL FROM",
                true,
            ),
            (
                "530 5.7.0 Must issue a STARTTLS command first\r\n",
                "MAIL FROM",
                false,
            ),
            ("451 later\r\n", "MAIL FROM", false),
        ] {
            let replies = Box::leak(Box::new(["220 hi\r\n", "250 hi\r\n", reply]));
            let (address, _told) = scripted(replies).await;
            let mut client = MailServer::plain(address).connect().await.unwrap();
            let err = client.sender("a@x.test").await.unwrap_err();
            let refusal = err.downcast_ref::<SmtpRefusal>().unwrap();
            assert_eq!((refusal.stage, refusal.is_final()), (stage, is_final));
            assert!(!err.to_string().contains(char::is_control), "{err}");
        }
        assert!(MailServer::encrypted("", None).is_err());
        assert!(MailServer::encrypted("[::1]:25", None)
            .unwrap()
            .is_encrypted());
        assert!(MailServer::encrypted("mail.test:25", Some("no certificate")).is_err());
    }
}
