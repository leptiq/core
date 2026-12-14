//! `leptiq admin ...` commands.

use clap::Subcommand;

use leptiq_core::{AppState, core::invites};

#[derive(Subcommand)]
pub enum AdminCommand {
    /// Create a single-use signup invite. Prints its signup link; with
    /// `--email`, sends the link (valid 7 days) through the `[smtp]` relay instead.
    Invite {
        #[arg(long)]
        email: Option<String>,
    },
    /// List users.
    Users,
    /// Grant or revoke admin rights.
    SetAdmin {
        username: String,
        #[arg(long, default_value_t = true)]
        admin: bool,
    },
    /// Delete a user and all their data.
    DeleteUser { username: String },
    /// Print the SRP modulus in use.
    Modulus,
}

pub async fn run(state: &AppState, cmd: AdminCommand) -> anyhow::Result<()> {
    match cmd {
        AdminCommand::Invite { email: None } => {
            let code = invites::create(state, None, None, None)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            // The account app only takes invites as a link.
            println!("{}", invites::link(state, &code));
        }
        AdminCommand::Invite { email: Some(email) } => {
            invites::send(state, &email, None)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            println!("invite sent to {email}");
        }
        AdminCommand::Users => {
            let rows: Vec<(String, String, i64)> =
                sqlx::query_as("SELECT id, name, is_admin FROM users ORDER BY created")
                    .fetch_all(&state.db)
                    .await?;
            for (id, name, admin) in rows {
                println!("{name}\t{id}{}", if admin != 0 { "\tadmin" } else { "" });
            }
        }
        AdminCommand::SetAdmin { username, admin } => {
            let res = sqlx::query("UPDATE users SET is_admin = $1 WHERE name = $2")
                .bind(admin as i64)
                .bind(username.to_lowercase())
                .execute(&state.db)
                .await?;
            anyhow::ensure!(res.rows_affected() == 1, "no such user");
        }
        AdminCommand::DeleteUser { username } => {
            let row: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE name = $1")
                .bind(username.to_lowercase())
                .fetch_optional(&state.db)
                .await?;
            let (user_id,) = row.ok_or_else(|| anyhow::anyhow!("no such user"))?;
            for product in &state.products {
                product
                    .on_user_deleted(state, &user_id)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            }
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(&user_id)
                .execute(&state.db)
                .await?;
        }
        AdminCommand::Modulus => println!("{}", state.modulus.signed),
    }
    Ok(())
}
