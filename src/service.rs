//! The `Chat` service other apps use to tell a channel something (a record
//! filed, a task done), as the person who did it.

use std::sync::Weak;

use ortus_core::instance::Instance;
use ortus_core::interfaces::ItemRef;
use ortus_core::storage::BoxFuture;

pub struct Service {
    pub instance: Weak<Instance>,
}

impl ortus_core::interfaces::Chat for Service {
    fn post<'a>(
        &'a self,
        user: &'a str,
        channel: &'a str,
        text: &'a str,
    ) -> BoxFuture<'a, Result<ItemRef, String>> {
        Box::pin(async move {
            let instance = self.instance.upgrade().ok_or("stopping")?;
            let me = ortus_core::auth::accounts::by_id(instance.store.as_ref(), user)
                .await
                .map_err(|e| e.to_string())?
                .ok_or("no such person")?;
            // The channel by its id, or by its name ("#flood-response").
            let s = instance.store.as_ref();
            let id = match crate::store::room(s, channel).await.map_err(|e| e.to_string())? {
                Some(r) => r.id,
                None => s
                    .query("SELECT id FROM chat_rooms WHERE name = $1 AND kind <> 'direct' ORDER BY created_at LIMIT 1", &[channel.trim_start_matches('#').into()])
                    .await
                    .map_err(|e| e.to_string())?
                    .first()
                    .and_then(|r| r.text(0).map(str::to_string))
                    .ok_or("no such channel")?,
            };
            let room = crate::api::joined(&instance, &me.id, &id)
                .await
                .map_err(|e| e.message)?;
            let v = crate::api::send(&instance, &me, &room, text, None, &[])
                .await
                .map_err(|e| e.message)?;
            let event = v["id"].as_str().unwrap_or_default().to_string();
            Ok(ItemRef {
                app: "chat".into(),
                id: event.clone(),
                path: format!("/chat?room={}&message={event}", room.id),
            })
        })
    }

    fn room<'a>(
        &'a self,
        user: &'a str,
        room: &'a str,
    ) -> BoxFuture<'a, Result<Option<ortus_core::interfaces::ChatRoom>, String>> {
        Box::pin(async move {
            let instance = self.instance.upgrade().ok_or("stopping")?;
            let Ok(r) = crate::api::joined(&instance, user, room).await else {
                return Ok(None);
            };
            let members = crate::store::members(instance.store.as_ref(), &r.id)
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|(_, _, state, _)| state == "join")
                .filter_map(|(_, u, _, _)| u)
                .collect();
            Ok(Some(ortus_core::interfaces::ChatRoom {
                id: r.id,
                name: r.name,
                kind: r.kind,
                encrypted: r.encrypted,
                members,
            }))
        })
    }

    fn create_room<'a>(
        &'a self,
        user: &'a str,
        name: &'a str,
        members: &'a [String],
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let instance = self.instance.upgrade().ok_or("stopping")?;
            let s = instance.store.as_ref();
            let e = |e: ortus_core::storage::StoreError| e.to_string();
            let server = crate::store::server_name(&instance);
            let name: String = name.chars().filter(|c| !c.is_control()).take(80).collect();
            let mut tx = s.begin().await.map_err(e)?;
            let (id, _) = crate::store::create_room(
                tx.as_mut(),
                &server,
                "private",
                if name.trim().is_empty() {
                    "call"
                } else {
                    name.trim()
                },
                "",
                None,
                user,
                false,
            )
            .await
            .map_err(e)?;
            crate::store::set_member(
                tx.as_mut(),
                &id,
                &crate::store::mxid(user, &server),
                Some(user),
                "join",
                "owner",
            )
            .await
            .map_err(e)?;
            // An event's room: the people invited are in it, so its call
            // is theirs to join.
            for m in members
                .iter()
                .filter(|m| m.as_str() != user)
                .take(crate::store::MAX_MEMBERS as usize)
            {
                crate::store::set_member(
                    tx.as_mut(),
                    &id,
                    &crate::store::mxid(m, &server),
                    Some(m),
                    "join",
                    "member",
                )
                .await
                .map_err(e)?;
            }
            tx.commit().await.map_err(e)?;
            ortus_core::auth::audit(
                &instance,
                ortus_core::audit::Event::new(
                    "chat.room_created",
                    ortus_core::audit::Outcome::Done,
                )
                .by(user)
                .on(&id)
                .with(serde_json::json!({"kind": "private", "name": name, "for": "event"})),
            )
            .await;
            Ok(id)
        })
    }

    fn notice<'a>(
        &'a self,
        user: &'a str,
        room: &'a str,
        kind: &'a str,
        about: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // Other apps' notices only: never a message or a membership.
            if !kind.starts_with("ortus.") || kind == "ortus.edited" {
                return Err("an app notice is ortus.<something>".into());
            }
            let instance = self.instance.upgrade().ok_or("stopping")?;
            crate::api::joined(&instance, user, room)
                .await
                .map_err(|e| e.message)?;
            crate::api::notice(&instance, room, kind, about, user)
                .await
                .map_err(|e| e.message)
        })
    }
}
