//! Chat on the start page (core's Today): the newest unread message that
//! names the person (or any unread one in a direct conversation), one per
//! room, and the rooms they were in lately with their unread counts.
//! Rooms with end-to-end encryption show no words, only the count.

use ortus_core::instance::Instance;
use ortus_core::today::{Item, Today};

use crate::store;

/// A message's words on the start page, at most this many letters.
const WORDS: usize = 120;

pub async fn today(instance: &Instance, user: &str, _now: i64) -> Result<Today, String> {
    let s = instance.store.as_ref();
    let e = |e: ortus_core::storage::StoreError| e.to_string();
    let me = store::mxid(user, &store::server_name(instance));
    let name_of = |id: String| async move {
        ortus_core::auth::accounts::by_id(s, &id)
            .await
            .ok()
            .flatten()
            .map(|u| u.name)
    };
    let mut today = Today::default();
    for (room, state, read) in store::rooms_of(s, user).await.map_err(e)? {
        if state != "join" {
            continue;
        }
        let place = if room.kind == "direct" {
            let mut other = String::new();
            for (member, id, _, _) in store::members(s, &room.id).await.map_err(e)? {
                if id.as_deref() == Some(user) {
                    continue;
                }
                other = match id {
                    Some(id) => name_of(id).await.unwrap_or(member),
                    None => member,
                };
                break;
            }
            other
        } else {
            format!("#{}", room.name)
        };
        let unread = s
            .query(
                "SELECT event_id, sender, sender_user, body, content, origin_ts FROM chat_events WHERE room = $1 AND seq > $2 AND kind = 'm.room.message' AND deleted_at IS NULL AND (sender_user IS NULL OR sender_user <> $3) ORDER BY seq DESC LIMIT 100",
                &[room.id.as_str().into(), read.into(), user.into()],
            )
            .await
            .map_err(e)?;
        if !room.encrypted {
            let for_me = unread
                .iter()
                .find(|r| room.kind == "direct" || r.text(4).unwrap_or_default().contains(&me));
            if let Some(r) = for_me {
                let sender = match r.text(2) {
                    Some(id) => name_of(id.to_string()).await,
                    None => None,
                }
                .unwrap_or_else(|| r.text(1).unwrap_or_default().to_string());
                let body: String = r.text(3).unwrap_or_default().chars().take(WORDS).collect();
                today.needs.push(Item {
                    kind: "mention".into(),
                    title: format!("“{}”", body.trim()),
                    detail: if room.kind == "direct" {
                        sender
                    } else {
                        format!("{place} · {sender}")
                    },
                    at: r.int(5).unwrap_or(0),
                    due: None,
                    path: format!(
                        "/chat?room={}&message={}",
                        room.id,
                        r.text(0).unwrap_or_default()
                    ),
                    count: None,
                });
            }
        }
        let last = s
            .query(
                "SELECT MAX(origin_ts) FROM chat_events WHERE room = $1 AND kind = 'm.room.message'",
                &[room.id.as_str().into()],
            )
            .await
            .map_err(e)?
            .first()
            .and_then(|r| r.int(0));
        if let Some(at) = last {
            let count = unread.len() as i64;
            today.recent.push(Item {
                kind: "room".into(),
                title: place,
                detail: String::new(),
                at,
                due: None,
                path: format!("/chat?room={}", room.id),
                count: (count > 0).then_some(count),
            });
        }
    }
    today.needs.sort_by_key(|i| std::cmp::Reverse(i.at));
    today.needs.truncate(4);
    today.recent.sort_by_key(|i| std::cmp::Reverse(i.at));
    today.recent.truncate(4);
    Ok(today)
}
