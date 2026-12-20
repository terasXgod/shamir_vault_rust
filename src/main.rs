use std::io::{self, Write};
use std::path::PathBuf;
use std::process;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use rpassword::prompt_password;

use shamir_vault::secure::SecretString;
use shamir_vault::vault::{VaultSession, default_share_dir, initialize, requires_passphrase};

#[derive(Parser)]
#[command(
    name = "shamir-vault",
    version,
    about = "Локальное парольное хранилище с кворумом долей Шамира"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init {
        #[arg(long, default_value = "vault.sv")]
        vault: PathBuf,
        #[arg(long, default_value_t = 2)]
        threshold: usize,
        #[arg(long, default_value_t = 3)]
        shares: usize,
        #[arg(long)]
        share_dir: Option<PathBuf>,
    },
    Add {
        #[command(flatten)]
        access: AccessArgs,
        #[arg(long)]
        name: String,
        #[arg(long)]
        username: String,
        #[arg(long, default_value = "")]
        url: String,
    },
    Update {
        #[command(flatten)]
        access: AccessArgs,
        #[arg(long)]
        name: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        change_password: bool,
    },
    List {
        #[command(flatten)]
        access: AccessArgs,
    },
    Get {
        #[command(flatten)]
        access: AccessArgs,
        #[arg(long)]
        name: String,
    },
    Remove {
        #[command(flatten)]
        access: AccessArgs,
        #[arg(long)]
        name: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args)]
struct AccessArgs {
    #[arg(long, default_value = "vault.sv")]
    vault: PathBuf,
    #[arg(long = "share", value_name = "FILE", required = true, num_args = 1..)]
    shares: Vec<PathBuf>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Ошибка: {error:#}");
        process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Init {
            vault,
            threshold,
            shares,
            share_dir,
        } => {
            let share_dir = share_dir.unwrap_or_else(|| default_share_dir(&vault));
            let passphrase = SecretString::new(prompt_password("Задайте парольную фразу доли: ")?);
            let confirmation = SecretString::new(prompt_password("Повторите парольную фразу: ")?);
            if passphrase.expose() != confirmation.expose() {
                bail!("парольные фразы не совпадают");
            }

            let share_paths =
                initialize(&vault, &share_dir, threshold, shares, passphrase.expose())?;
            println!("Создано зашифрованное хранилище: {}", vault.display());
            println!("Сохраните доли отдельно друг от друга:");
            for path in share_paths {
                println!("  {}", path.display());
            }
            println!(
                "Для восстановления потребуется любые {} доли; парольная фраза нужна только при выборе доли share-1.pass.",
                threshold
            );
        }
        Command::Add {
            access,
            name,
            username,
            url,
        } => {
            let mut session = open_session(access)?;
            let password = SecretString::new(prompt_password("Пароль для новой записи: ")?);
            session.add(name, username, url, password)?;
            session.save()?;
            println!("Запись добавлена.");
        }
        Command::Update {
            access,
            name,
            username,
            url,
            change_password,
        } => {
            if username.is_none() && url.is_none() && !change_password {
                bail!("укажите --username, --url и/или --change-password");
            }
            let mut session = open_session(access)?;
            let password = if change_password {
                Some(SecretString::new(prompt_password("Новый пароль: ")?))
            } else {
                None
            };
            session.update(&name, username, url, password)?;
            session.save()?;
            println!("Запись обновлена.");
        }
        Command::List { access } => {
            let session = open_session(access)?;
            for (name, entry) in session.entries() {
                println!("{name}\t{}\t{}", entry.username(), entry.url());
            }
        }
        Command::Get { access, name } => {
            let session = open_session(access)?;
            let entry = session
                .get(&name)
                .with_context(|| format!("запись «{name}» не найдена"))?;
            println!("Название: {name}");
            println!("Имя пользователя: {}", entry.username());
            println!("URL: {}", entry.url());
            println!("Пароль: {}", entry.password());
        }
        Command::Remove { access, name, yes } => {
            if !yes && !confirm_removal(&name)? {
                println!("Удаление отменено.");
                return Ok(());
            }
            let mut session = open_session(access)?;
            session.remove(&name)?;
            session.save()?;
            println!("Запись удалена.");
        }
    }
    Ok(())
}

fn open_session(access: AccessArgs) -> Result<VaultSession> {
    let passphrase = if requires_passphrase(&access.shares)? {
        Some(SecretString::new(prompt_password(
            "Парольная фраза доли: ",
        )?))
    } else {
        None
    };
    VaultSession::open(
        &access.vault,
        &access.shares,
        passphrase.as_ref().map(SecretString::expose),
    )
}

fn confirm_removal(name: &str) -> Result<bool> {
    print!("Удалить запись «{name}»? [y/N] ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim(),
        "y" | "Y" | "yes" | "д" | "Д" | "да" | "Да"
    ))
}
