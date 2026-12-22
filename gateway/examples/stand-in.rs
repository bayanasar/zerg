// SPDX-License-Identifier: BSD-3-Clause

//! Everything the gateway talks to, pretended on this machine, to try it
//! without an account anywhere: a model supplier that answers "You said: …",
//! and a login that asks for no password but who you want to be.
//!
//!     cargo run -p zerg-gateway --example stand-in -- DIRECTORY
//!
//! It writes a configuration into DIRECTORY, says how to start the gateway
//! with it, and serves until it is stopped. Never give either to anyone but
//! yourself: they listen on this machine only, and check nothing.

#[cfg(unix)]
#[path = "../tests/stand_in/mod.rs"]
mod stand_in;

#[cfg(not(unix))]
fn main() {
    eprintln!("The gateway runs on Linux, and so does this.");
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::fs;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::path::PathBuf;

    use serde_json::json;
    use stand_in::login::{Client, Login};
    use stand_in::supplier::Supplier;

    const KEY: &str = "sk-a-suppliers-key-that-only-the-gateway-has";
    const SECRET: &str = "the-gateways-own-secret-at-the-login";

    let dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("say into which directory the configuration goes")?;
    fs::create_dir_all(&dir)?;
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        // A configuration that is already there may have been changed.
        match fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => std::io::Write::write_all(&mut file, text.as_bytes()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    };

    let supplier = Supplier::start("127.0.0.1:9101".parse()?, KEY).await;
    let client = Client {
        id: "gateway".into(),
        secret: SECRET.into(),
        redirect: "http://localhost:8080/login/callback".into(),
    };
    let person = |sub: &str, name: &str, groups: &[&str], roles: &[&str]| {
        json!({ "sub": sub, "name": name, "email": format!("{sub}@example.com"),
            "groups": groups, "roles": roles })
    };
    let people = vec![
        person("ada", "Ada, an administrator", &["research"], &["admin"]),
        person("bo", "Bo, in sales", &["sales"], &[]),
        person("cy", "Cy, in no department", &[], &[]),
    ];
    let login = Login::start("127.0.0.1:9102".parse()?, client, people).await;

    write("supplier.key", KEY)?;
    write("login.secret", SECRET)?;
    write(
        "gateway.yaml",
        &format!(
            "suppliers:
  pretended:
    key_file: supplier.key
    openai: {}
    anthropic: {}
    plain_http: true
aliases:
  default: {{ supplier: pretended, model: large }}
  code: {{ supplier: pretended, model: coder }}
  cheap: {{ supplier: pretended, model: small }}
quotas:
  default: 100000
  departments:
    research: {{ name: Research, tokens: 1000000 }}
    sales: {{ name: Sales, tokens: 500 }}
",
            supplier.openai(),
            supplier.anthropic()
        ),
    )?;

    let dir = dir.canonicalize()?;
    println!(
        "The supplier and the login are there. Start the gateway in another terminal, with a
PostgreSQL database of yours in place of the one here:

  ZERG_GATEWAY_LOGIN_SECRET_FILE='{dir}/login.secret' \\
  cargo run -p zerg-gateway -- serve \\
    --config '{dir}/gateway.yaml' \\
    --public-url http://localhost:8080 \\
    --login-issuer {issuer} \\
    --database postgres://postgres@localhost/postgres

Then open http://localhost:8080. Stop this with Ctrl-C.",
        dir = dir.display(),
        issuer = login.issuer(),
    );
    tokio::signal::ctrl_c().await?;
    Ok(())
}
