//! Server discovery, invite-only signup, email invites and the client
//! version floor.

mod common;

use common::*;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::mpsc,
};

fn root(server: &TestServer) -> String {
    server.base.trim_end_matches("/api").to_string()
}

#[tokio::test]
async fn well_known_document() {
    let server = server_with(|c| {
        c.public_url = "https://pass.example.test".into();
        c.support_url = Some("https://help.example.test".into());
        c.min_client_versions
            .insert("web-pass-extension".into(), "1.44.0".into());
    })
    .await;
    // No app version needed, and served at the host root.
    let resp = reqwest::get(format!("{}/.well-known/leptiq", root(&server)))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let doc: Value = resp.json().await.unwrap();
    assert_eq!(doc["Code"], 1000);
    assert_eq!(doc["Server"], "leptiq");
    assert_eq!(doc["ApiUrl"], "https://pass.example.test/api");
    assert_eq!(doc["Apps"]["account"], "https://account.example.test");
    assert_eq!(doc["Apps"]["pass"], "https://pass.example.test");
    assert_eq!(doc["Apps"]["lumo"], "https://lumo.example.test");
    assert_eq!(doc["MinClientVersions"]["web-pass-extension"], "1.44.0");
    assert_eq!(doc["Signup"]["Invite"], true);
    assert_eq!(doc["Signup"]["Oidc"], Value::Null);
    assert_eq!(doc["SrpModulusKey"], Value::Null);
    assert_eq!(doc["SupportUrl"], "https://help.example.test");
}

#[tokio::test]
async fn path_layout() {
    let server = server_with(|c| {
        c.public_url = "https://leptiq.example.test".into();
        c.layout = leptiq_core::config::AppLayout::Path;
        c.app_urls
            .insert("drive".into(), "https://files.example.test/".into());
    })
    .await;
    let doc: Value = reqwest::get(format!("{}/.well-known/leptiq", root(&server)))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        doc["Apps"]["account"],
        "https://leptiq.example.test/account"
    );
    assert_eq!(doc["Apps"]["pass"], "https://leptiq.example.test/pass");
    assert_eq!(doc["Apps"]["drive"], "https://files.example.test");
}

/// In the path layout the account app loads its challenge frame from its own
/// host, below the API (`/api/challenge/v4/html`), without an app version.
#[tokio::test]
async fn challenge_frame_below_the_api() {
    let server = server_with(|c| {
        c.layout = leptiq_core::config::AppLayout::Path;
        c.base_paths = vec!["/api".into()];
    })
    .await;
    for url in [
        format!("{}/challenge/v4/html", server.base),
        format!("{}/challenge/v4/html", root(&server)),
    ] {
        let resp = reqwest::get(&url).await.unwrap();
        assert_eq!(resp.status(), 200, "{url}");
        assert!(resp.text().await.unwrap().contains("<html"), "{url}");
    }
}

/// POSTs a signup with `invite_headers` and returns the response body.
async fn try_signup(server: &TestServer, name: &str, invite: Option<&str>) -> Value {
    let c = Client::new(server);
    let m = c.get("core/v4/auth/modulus").await;
    let mut req = reqwest::Client::new()
        .post(format!("{}/core/v4/users", server.base))
        .header("x-pm-appversion", "web-account@5.0.0")
        .json(&json!({
            "Username": name, "Type": 1,
            "Auth": { "Version": 4, "ModulusID": m["ModulusID"], "Salt": "c2FsdA==", "Verifier": "dmVyaWZpZXI=" }
        }));
    if let Some(code) = invite {
        req = req
            .header("x-pm-human-verification-token", code)
            .header("x-pm-human-verification-token-type", "invite");
    }
    req.send().await.unwrap().json().await.unwrap()
}

#[tokio::test]
async fn signup_needs_a_valid_invite() {
    let server = server().await;
    let none = try_signup(&server, &unique("nobody"), None).await;
    assert_ne!(none["Code"], 1000, "signup without invite: {none}");

    let code = leptiq_core::core::invites::create(&server.state, None, None, None)
        .await
        .unwrap();
    let (selector, token) = code.split_once(':').unwrap();
    let c = Client::new(&server);
    let check = c
        .post(
            "core/v4/invites/check",
            json!({ "Selector": selector, "Token": token, "Type": 1 }),
        )
        .await;
    assert_eq!(check["Valid"], 1);
    let bad = c
        .post(
            "core/v4/invites/check",
            json!({ "Selector": selector, "Token": "wrong", "Type": 1 }),
        )
        .await;
    assert_eq!(bad["Valid"], 0);

    // The account app's header form, as sent after `/pre-invite/<selector>/<token>`.
    let ok = try_signup(&server, &unique("invited"), Some(&code)).await;
    assert_eq!(ok["Code"], 1000, "{ok}");
    let again = try_signup(&server, &unique("second"), Some(&code)).await;
    assert_ne!(again["Code"], 1000, "an invite works once: {again}");

    // Expired invites are refused.
    let expired = leptiq_core::core::invites::create(&server.state, None, None, Some(-1))
        .await
        .unwrap();
    let r = try_signup(&server, &unique("late"), Some(&expired)).await;
    assert_ne!(r["Code"], 1000, "{r}");
}

#[tokio::test]
async fn taken_username_keeps_the_invite() {
    let server = server().await;
    let name = unique("taken");
    Client::signup(&server, &name, "pw").await;
    let code = leptiq_core::core::invites::create(&server.state, None, None, None)
        .await
        .unwrap();
    let r = try_signup(&server, &name, Some(&code)).await;
    assert_ne!(r["Code"], 1000);
    assert!(
        leptiq_core::core::invites::is_valid(&server.state, &code)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn closed_signup_refuses_invites() {
    let server = server_with(|c| c.signup = leptiq_core::config::SignupPolicy::Closed).await;
    let code = leptiq_core::core::invites::create(&server.state, None, None, None)
        .await
        .unwrap();
    let r = try_signup(&server, &unique("closed"), Some(&code)).await;
    assert_ne!(r["Code"], 1000, "{r}");
}

/// A minimal SMTP server that hands each received message to `tx`.
async fn smtp_stub() -> (u16, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut lines = BufReader::new(r).lines();
                w.write_all(b"220 stub\r\n").await.unwrap();
                let mut data: Option<String> = None;
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(buf) = data.as_mut() {
                        if line == "." {
                            tx.send(data.take().unwrap()).unwrap();
                            w.write_all(b"250 ok\r\n").await.unwrap();
                        } else {
                            buf.push_str(&line);
                            buf.push('\n');
                        }
                        continue;
                    }
                    let reply: &[u8] = match line.get(..4).unwrap_or("").to_uppercase().as_str() {
                        "EHLO" | "HELO" => b"250 stub\r\n",
                        "DATA" => {
                            data = Some(String::new());
                            b"354 go\r\n"
                        }
                        "QUIT" => {
                            w.write_all(b"221 bye\r\n").await.unwrap();
                            break;
                        }
                        _ => b"250 ok\r\n",
                    };
                    w.write_all(reply).await.unwrap();
                }
            });
        }
    });
    (port, rx)
}

#[tokio::test]
async fn admins_email_invites() {
    let (port, mut mails) = smtp_stub().await;
    let server = server_with(|c| {
        c.public_url = "https://pass.example.test".into();
        c.smtp.host = "127.0.0.1".into();
        c.smtp.port = port;
        c.smtp.security = "none".into();
        c.smtp.from = "leptiq@example.test".into();
    })
    .await;
    let admin_name = unique("admin");
    let admin = Client::signup(&server, &admin_name, "pw").await;
    // Tests share a Postgres database, so "first account is admin" can't be relied on.
    sqlx::query("UPDATE users SET is_admin = 1 WHERE name = $1")
        .bind(&admin_name)
        .execute(&server.state.db)
        .await
        .unwrap();
    let user = Client::signup(&server, &unique("user"), "pw").await;
    sqlx::query("UPDATE users SET is_admin = 0 WHERE name = $1")
        .bind(user.username.as_str())
        .execute(&server.state.db)
        .await
        .unwrap();

    let denied = user
        .req(
            "POST",
            "leptiq/v1/admin/invites",
            Some(json!({ "Email": "new@example.org" })),
        )
        .await;
    assert_eq!(denied.status, 403);

    let sent = admin
        .post(
            "leptiq/v1/admin/invites",
            json!({ "Email": "new@example.org" }),
        )
        .await;
    assert_eq!(sent["Code"], 1000, "{sent}");
    // Undo quoted-printable soft line breaks: the link is longer than 76 columns.
    let mail = mails.recv().await.unwrap().replace("=\n", "");
    let link = mail
        .lines()
        .find(|l| l.starts_with("https://account.example.test/pre-invite/"))
        .unwrap_or_else(|| panic!("no invite link in:\n{mail}"));
    let parts: Vec<&str> = link.rsplit('/').take(2).collect();
    let code = format!("{}:{}", parts[1], parts[0]);
    let r = try_signup(&server, &unique("emailed"), Some(&code)).await;
    assert_eq!(r["Code"], 1000, "{r}");
}

#[tokio::test]
async fn old_clients_are_refused() {
    let server = server_with(|c| {
        c.min_client_versions
            .insert("web-pass-extension".into(), "1.44.0".into());
    })
    .await;
    let get = |version: &'static str| {
        let url = format!("{}/tests/ping", server.base);
        async move {
            reqwest::Client::new()
                .get(url)
                .header("x-pm-appversion", version)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    assert_eq!(get("web-pass-extension@1.43.9").await["Code"], 5003);
    assert_eq!(get("web-pass-extension@1.44.0").await["Code"], 1000);
    assert_eq!(get("web-pass-extension@1.45.0-beta.1").await["Code"], 1000);
    assert_eq!(get("web-pass@1.0.0").await["Code"], 1000);
}
