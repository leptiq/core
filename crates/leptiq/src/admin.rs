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
    /// Grant or revoke admin rights (`--admin=false`). For OIDC accounts this
    /// overrides `oidc.admin_group` until `clear-admin-override`.
    SetAdmin {
        username: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set,
              num_args = 0..=1, default_missing_value = "true")]
        admin: bool,
    },
    /// Let an OIDC account's admin rights follow `oidc.admin_group` again
    /// (applied at its next sign-in).
    ClearAdminOverride { username: String },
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
            let rows: Vec<(String, String, i64, Option<i64>, Option<String>)> = sqlx::query_as(
                "SELECT id, name, is_admin, admin_override, oidc_subject FROM users ORDER BY created",
            )
            .fetch_all(&state.db)
            .await?;
            for (id, name, admin, admin_override, oidc) in rows {
                let mut line = format!("{name}\t{id}");
                if admin != 0 {
                    line.push_str("\tadmin");
                }
                if admin_override.is_some() {
                    line.push_str("\t(set by hand)");
                }
                if oidc.is_some() {
                    line.push_str("\toidc");
                }
                println!("{line}");
            }
        }
        AdminCommand::SetAdmin { username, admin } => {
            let res =
                sqlx::query("UPDATE users SET is_admin = $1, admin_override = $1 WHERE name = $2")
                    .bind(admin as i64)
                    .bind(username.to_lowercase())
                    .execute(&state.db)
                    .await?;
            anyhow::ensure!(res.rows_affected() == 1, "no such user");
        }
        AdminCommand::ClearAdminOverride { username } => {
            let res = sqlx::query("UPDATE users SET admin_override = NULL WHERE name = $1")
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
