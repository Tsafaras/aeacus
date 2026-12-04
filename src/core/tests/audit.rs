use serde_json::json;

use super::*;

#[test]
fn an_entry_names_a_user_by_its_id_or_by_its_address_never_both() {
    let entry = |who: Who, reason| AuditEntry {
        at: Utc::now(),
        action: "sign_in_refused",
        who,
        reason,
        details: Trail::default().with("method", "email_link").details,
        address: None,
    };
    let id = Uuid::nil();
    assert_eq!(
        entry(Who::User(id), Some("expired")).payload(),
        json!({"action": "sign_in_refused", "user_id": id.to_string(), "reason": "expired", "method": "email_link"})
    );
    assert_eq!(
        entry(Who::Address("a@b.c".to_owned()), None).payload(),
        json!({"action": "sign_in_refused", "email": "a@b.c", "method": "email_link"})
    );
    assert_eq!(
        entry(Who::Unknown, None).payload(),
        json!({"action": "sign_in_refused", "method": "email_link"})
    );
    let mut trail = Trail::of(id);
    assert_eq!(trail.refuse("banned", 403), 403);
    assert_eq!((trail.who, trail.reason), (Who::User(id), Some("banned")));
}
