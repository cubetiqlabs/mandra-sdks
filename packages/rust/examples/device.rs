//! A command line tool that people sign in to with their browser.
//!
//! `MANDRA_ISSUER=https://... MANDRA_APP=app_... cargo run --example device`
//!
//! In Mandra, turn on device sign-in for the app. A native app has no secret.

use std::env;

use mandra::App;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let app = App::new(&env::var("MANDRA_ISSUER")?, &env::var("MANDRA_APP")?, None)?;
    let device = app.start_device(&[], None).await?;
    println!(
        "Open {} and enter {}",
        device.verification_uri, device.user_code
    );
    match app.wait_device(&device).await {
        Ok(tokens) => println!(
            "Signed in as {}",
            tokens.person.expect("openid was asked for").id
        ),
        Err(error) if error.code() == "access_denied" => println!("You said no."),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
