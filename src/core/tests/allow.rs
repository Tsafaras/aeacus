use jiff::Timestamp;
use serde_json::json;
use uuid::Uuid;

use super::*;

fn input(email: &str, verified: bool) -> HookInput {
    let claims = json!({"sub": "someone", "email": email, "email_verified": verified});
    let Value::Object(claims) = claims else { unreachable!() };
    HookInput {
        user_id: Uuid::new_v4(),
        claims,
        authentication_method: "oidc".to_owned(),
        account_role: None,
        at: Timestamp::now(),
    }
}

async fn lets_in(list: &AllowList, email: &str) -> bool {
    match list.customize(input(email, true)).await {
        Ok(_) => true,
        Err(refused) => {
            assert_eq!((refused.status, refused.code), (403, Some("hook_refused")));
            false
        }
    }
}

#[tokio::test]
async fn an_address_or_its_domain_whole_lets_in() {
    let list = AllowList::new(&["Ann@Other.example", "example.com"]).unwrap();
    for email in [
        "ann@other.example",
        "ANN@OTHER.EXAMPLE",
        "bob@example.com",
        "Bob@Example.COM",
    ] {
        assert!(lets_in(&list, email).await, "{email}");
    }
    for email in [
        "bob@other.example",
        "bob@evil-example.com",
        "bob@example.com.evil.org",
        "bob@eu.example.com",
        "bob@xexample.com",
        "example.com@evil.org",
        "bob@example.co",
        "bob@example.com.",
    ] {
        assert!(!lets_in(&list, email).await, "{email}");
    }
}

#[tokio::test]
async fn an_address_nobody_proved_is_refused_even_listed() {
    let list = AllowList::new(&["example.com"]).unwrap();
    assert!(list.customize(input("ann@example.com", false)).await.is_err());
    let mut no_address = input("ann@example.com", true);
    no_address.claims.remove("email");
    assert!(list.customize(no_address).await.is_err());
}

struct Adds;

#[async_trait]
impl ClaimsHook for Adds {
    async fn customize(&self, input: HookInput) -> Result<Json, AuthError> {
        let mut claims = input.claims;
        claims.insert("host".to_owned(), json!(true));
        Ok(claims)
    }
}

#[tokio::test]
async fn the_host_s_hook_has_its_say_after_the_list() {
    let list = AllowList::new(&["example.com"]).unwrap().then(Arc::new(Adds));
    let claims = list.customize(input("ann@example.com", true)).await.unwrap();
    assert_eq!(claims["host"], json!(true));
    assert!(list.customize(input("ann@other.example", true)).await.is_err());
}

#[test]
fn an_entry_that_is_neither_is_refused() {
    assert!(AllowList::new(&[]).is_err());
    for entry in [
        "",
        ".example.com",
        "*.example.com",
        "example.com.",
        "exa mple.com",
        "@",
        "ann@",
        "a/b",
    ] {
        assert!(AllowList::new(&[entry]).is_err(), "{entry:?}");
    }
}
