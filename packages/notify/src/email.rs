//! Alert mail over SMTP, as plain text, one mail to all recipients.

use async_trait::async_trait;
use headquarter_core::{DomainError, DomainResult, Message, Notifier};
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use url::Url;

use crate::{SetupError, TIMEOUT};

const KEY: &str = "notify.email.failed";

pub struct Email {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    to: Vec<Mailbox>,
}

impl Email {
    /// Mail through the server at `url`, `smtps://user:password@mail.example.com` or
    /// `smtp://user:password@mail.example.com:587?tls=required`, from and to these mailboxes. A
    /// password never goes out in the clear: without TLS the URL holds none.
    pub fn new(url: &str, from: &str, to: &[String]) -> Result<Self, SetupError> {
        const URL: SetupError = SetupError(
            "the SMTP address must be smtps://user:password@host or smtp://user:password@host:587?tls=required",
        );
        let parsed = Url::parse(url).map_err(|_| URL)?;
        let encrypted = parsed.scheme() == "smtps" || parsed.query() == Some("tls=required");
        if !encrypted && (parsed.password().is_some() || !parsed.username().is_empty()) {
            return Err(SetupError(
                "the SMTP address holds a password and would send it without TLS",
            ));
        }
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(url)
            .map_err(|_| URL)?
            .timeout(Some(TIMEOUT))
            .build();
        let from = from
            .parse()
            .map_err(|_| SetupError("the sender is not a mail address"))?;
        let to = to
            .iter()
            .map(|address| address.parse())
            .collect::<Result<Vec<Mailbox>, _>>()
            .map_err(|_| SetupError("a recipient is not a mail address"))?;
        if to.is_empty() {
            return Err(SetupError("there is no recipient"));
        }
        Ok(Self {
            transport,
            from,
            to,
        })
    }

    fn mail(&self, message: &Message) -> DomainResult<lettre::Message> {
        let mail = lettre::Message::builder()
            .from(self.from.clone())
            .subject(&message.title)
            .header(ContentType::TEXT_PLAIN);
        self.to
            .iter()
            .fold(mail, |mail, to| mail.to(to.clone()))
            .body(message.text.clone())
            .map_err(|error| DomainError::internal(KEY, error))
    }
}

#[async_trait]
impl Notifier for Email {
    fn channel(&self) -> &'static str {
        "email"
    }

    /// Fails when the server refuses one of the recipients, so a wrong address shows.
    async fn send(&self, message: &Message) -> DomainResult<()> {
        self.transport
            .send(self.mail(message)?)
            .await
            .map(|_| ())
            .map_err(|error| DomainError::internal(KEY, error))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    use super::*;

    fn to(addresses: &[&str]) -> Vec<String> {
        addresses.iter().map(|one| (*one).to_owned()).collect()
    }

    #[tokio::test]
    async fn refuses_settings_that_cannot_work_or_leak() {
        let from = "Headquarter <hq@example.com>";
        let someone = to(&["someone@example.com"]);
        for good in [
            "smtps://user:secret@mail.example.com",
            "smtp://user:secret@mail.example.com:587?tls=required",
            "smtp://127.0.0.1:1025",
        ] {
            assert!(Email::new(good, from, &someone).is_ok(), "{good}");
        }
        for bad in [
            "smtp://user:secret@mail.example.com:587",
            "smtp://user:secret@mail.example.com:587?tls=opportunistic",
            "https://user:secret@mail.example.com",
            "secret",
        ] {
            let error = Email::new(bad, from, &someone).err().expect(bad);
            assert!(!error.to_string().contains("secret"), "{error}");
        }
        let url = "smtp://127.0.0.1:1025";
        assert!(Email::new(url, "nobody", &someone).is_err());
        assert!(Email::new(url, from, &to(&["nobody"])).is_err());
        assert!(Email::new(url, from, &[]).is_err());
    }

    /// A mail server for one mail; returns what the client said.
    async fn serve(listener: TcpListener) -> Vec<String> {
        let (stream, _) = listener.accept().await.expect("accepted");
        let mut stream = BufReader::new(stream);
        let mut said = Vec::new();
        stream.write_all(b"220 mail\r\n").await.expect("greeted");
        let mut data = false;
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).await.expect("read") == 0 {
                return said;
            }
            let line = line.trim_end().to_owned();
            let answer: &[u8] = match (data, line.as_str()) {
                (true, ".") => {
                    data = false;
                    b"250 ok\r\n"
                }
                (true, _) => b"",
                (false, "DATA") => {
                    data = true;
                    b"354 go on\r\n"
                }
                (false, "QUIT") => b"221 bye\r\n",
                _ => b"250 ok\r\n",
            };
            stream.write_all(answer).await.expect("answered");
            said.push(line);
        }
    }

    #[tokio::test]
    async fn sends_one_mail_to_everybody() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let url = format!("smtp://{}", listener.local_addr().expect("address"));
        let everybody = to(&["one@example.com", "Two <two@example.com>"]);
        let email = Email::new(&url, "hq@example.com", &everybody).expect("valid");
        let message = Message {
            title: "Critical: nas: Disk use of / is 91%, above 85%".to_owned(),
            text: "Since 2026-12-25 08:00 UTC".to_owned(),
            urgent: true,
        };
        let server = tokio::spawn(serve(listener));
        email.send(&message).await.expect("sent");
        drop(email);
        let said = server.await.expect("served");
        assert!(said.iter().any(|line| line == "RCPT TO:<two@example.com>"));
        assert!(said.contains(&format!("Subject: {}", message.title)));
        assert!(said.contains(&message.text));
    }
}
