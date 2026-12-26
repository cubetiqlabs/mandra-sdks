//! A command line tool that people sign in to with a browser, on this computer
//! or on their phone.

use std::{env, error::Error};

use mandra::App;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let issuer =
        env::var("MANDRA_ISSUER").unwrap_or_else(|_| "https://mandra-staging.cubis.tech".into());
    let app = App::new(&issuer, &env::var("MANDRA_CLI")?, None)?; // a native app has no secret

    let device = app.start_device(&[], None).await?;
    println!(
        "Open {} and enter {}",
        device.verification_uri, device.user_code
    );
    let tokens = match app.wait_device(&device).await {
        Err(error) if error.code() == "access_denied" => return Err("You said no.".into()),
        Err(error) if error.code() == "expired_token" => {
            return Err("The code has expired.".into());
        }
        tokens => tokens?,
    };
    let person = tokens.person.expect("openid was asked for");
    let info = app.user_info(&tokens.access_token, &person.id).await?;
    let name = info.name.or(info.email).unwrap_or_default();
    println!("Signed in as {name} ({})", person.id);
    Ok(())
}
