//! Chat on the start page (core's Today), on both shapes: the newest
//! unread message naming the person, any unread one in a direct
//! conversation, and the rooms lately with their unread counts.

mod common;

use std::sync::Arc;

use ortus_core::auth::accounts::Role;
use ortus_core::instance::testing_auth::signed_in;
use rust_web_server::test_client::TestClient;
use serde_json::{json, Value};

fn call<A: rust_web_server::application::Application>(
    client: &TestClient<A>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (i16, Value) {
    let url = format!("/api/v1{path}");
    let mut r = match method {
        "GET" => client.get(&url),
        "PATCH" => client.patch(&url),
        "DELETE" => client.delete(&url),
        _ => client.post(&url),
    };
    r = r
        .header("Authorization", &format!("Bearer {token}"))
        .header("X-Requested-With", "ortus");
    if let Some(b) = body {
        r = r
            .header("Content-Type", "application/json")
            .body_bytes(b.to_string().into_bytes());
    }
    let response = r.send();
    (
        response.status(),
        serde_json::from_slice(response.body_bytes()).unwrap_or(Value::Null),
    )
}

#[test]
fn today_shows_mentions_direct_messages_and_rooms() {
    for (name, instance, _keep) in common::installations() {
        for app in instance.apps.clone() {
            app.provide(&instance, &instance.services);
        }
        let client = TestClient::new(ortus_core::app(Arc::clone(&instance)));
        let olena = signed_in(&instance, "olena@ministry.example", Role::Owner);
        let marek = signed_in(&instance, "marek@ministry.example", Role::Member);
        let (_, ch) = call(
            &client,
            &olena,
            "POST",
            "/chat/rooms",
            Some(
                json!({"kind": "channel", "name": "#harbour-library", "members": ["marek@ministry.example"]}),
            ),
        );
        let room = ch["id"].as_str().unwrap().to_string();
        call(
            &client,
            &marek,
            "POST",
            &format!("/chat/rooms/{room}/join"),
            None,
        );
        let say = |token: &str, room: &str, body: Value| {
            let (status, v) = call(
                &client,
                token,
                "POST",
                &format!("/chat/rooms/{room}/messages"),
                Some(body),
            );
            assert_eq!(200, status, "{v}");
        };
        say(&olena, &room, json!({"text": "Renders are in Drive."}));
        say(
            &olena,
            &room,
            json!({"text": "Can we show the new façade at the review?", "mentions": ["marek@ministry.example"]}),
        );
        say(
            &olena,
            &room,
            json!({"text": "One more thing, not for Marek."}),
        );
        let (_, dm) = call(
            &client,
            &olena,
            "POST",
            "/chat/rooms",
            Some(json!({"kind": "direct", "members": ["marek@ministry.example"]})),
        );
        let dm = dm["id"].as_str().unwrap().to_string();
        call(
            &client,
            &marek,
            "POST",
            &format!("/chat/rooms/{dm}/join"),
            None,
        );
        say(&olena, &dm, json!({"text": "Lunch?"}));

        let (status, today) = call(&client, &marek, "GET", "/today", None);
        assert_eq!(200, status, "{name}: {today}");
        let needs: Vec<&str> = today["needs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["title"].as_str().unwrap())
            .collect();
        assert_eq!(
            vec!["“Lunch?”", "“Can we show the new façade at the review?”"],
            needs,
            "{name}: {today}"
        );
        assert_eq!(
            "#harbour-library · olena@ministry.example", today["needs"][1]["detail"],
            "{name}: {today}"
        );
        assert!(today["needs"][1]["path"]
            .as_str()
            .unwrap()
            .starts_with(&format!("/chat?room={room}&message=")));
        let recent: Vec<(&str, i64)> = today["recent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["title"].as_str().unwrap(),
                    i["count"].as_i64().unwrap_or(0),
                )
            })
            .collect();
        assert!(recent.contains(&("#harbour-library", 3)), "{name}: {today}");
        assert!(
            recent.contains(&("olena@ministry.example", 1)),
            "the direct conversation, by the other person: {today}"
        );
        // Olena wrote everything: nothing waits for her.
        let (_, hers) = call(&client, &olena, "GET", "/today", None);
        assert_eq!(0, hers["needs"].as_array().unwrap().len(), "{name}: {hers}");
    }
}

#[test]
fn another_app_makes_a_private_room_with_people_in_it() {
    for (name, instance, _keep) in common::installations() {
        for app in instance.apps.clone() {
            app.provide(&instance, &instance.services);
        }
        let client = TestClient::new(ortus_core::app(Arc::clone(&instance)));
        let olena = signed_in(&instance, "olena@ministry.example", Role::Owner);
        let marek = signed_in(&instance, "marek@ministry.example", Role::Member);
        let id = |e: &str| {
            ortus_core::runtime::block_on(ortus_core::auth::accounts::by_email(
                instance.store.as_ref(),
                e,
            ))
            .unwrap()
            .unwrap()
            .id
        };
        let chat =
            ortus_core::runtime::block_on(instance.service::<dyn ortus_core::interfaces::Chat>())
                .unwrap();
        let room = ortus_core::runtime::block_on(chat.create_room(
            &id("olena@ministry.example"),
            "Client review",
            &[id("marek@ministry.example")],
        ))
        .unwrap();
        // Both are in it, already joined; it is private.
        let (_, mine) = call(&client, &marek, "GET", &format!("/chat/rooms/{room}"), None);
        assert_eq!(json!("private"), mine["kind"], "{name}: {mine}");
        assert_eq!(json!("join"), mine["state"], "{name}: {mine}");
        let (status, _) = call(
            &client,
            &olena,
            "POST",
            &format!("/chat/rooms/{room}/messages"),
            Some(json!({"text": "Agenda attached."})),
        );
        assert_eq!(200, status, "{name}");
    }
}
