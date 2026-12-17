#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Home Player name and Game > Profiles profile 1 stay in step.

mod common;

use std::fs;

use common::state;
use exmbo_launcher::ui::app::{self, Message};
use exmbo_launcher::ui::pages::game::ProfileMessage;
use serde_json::json;

fn home_name(state: &mut app::State, name: &str) {
    let _ = app::update(state, Message::Set("player_name".into(), json!(name)));
}

fn rename(state: &mut app::State, id: &str, name: &str) {
    let _ = app::update(
        state,
        Message::Profile(ProfileMessage::Rename(id.into(), name.into())),
    );
}

#[test]
fn home_and_profile_one_follow_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = state(dir.path());
    let list = state.paths.user_dir("").join("profiles.txt");
    assert_eq!(fs::read_to_string(&list).unwrap(), "1\tPlayer\n");

    // Home -> profile 1
    home_name(&mut state, "Saber");
    assert_eq!(state.store.text("player_name"), "Saber");
    assert_eq!(state.profiles[0].name, "Saber");
    assert_eq!(fs::read_to_string(&list).unwrap(), "1\tSaber\n");

    // Game > Profiles -> Home
    rename(&mut state, "1", "Alice");
    assert_eq!(state.profiles[0].name, "Alice");
    assert_eq!(state.store.text("player_name"), "Alice");
    assert_eq!(fs::read_to_string(&list).unwrap(), "1\tAlice\n");

    // Clearing the Home name returns profile 1 to the game's default.
    home_name(&mut state, "");
    assert_eq!(state.store.text("player_name"), "");
    assert_eq!(state.profiles[0].name, "Player");
    assert_eq!(fs::read_to_string(&list).unwrap(), "1\tPlayer\n");
}

#[test]
fn the_first_profile_follows_the_saved_home_name_on_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let user = root.join("user");
    fs::create_dir_all(&user).unwrap();
    fs::write(user.join("profiles.txt"), "1\tPlayer\n2\tLeah\n").unwrap();
    fs::write(root.join("settings.json"), r#"{"player_name":"Saber"}"#).unwrap();

    let opened = state(root);
    assert_eq!(opened.store.text("player_name"), "Saber");
    assert_eq!(opened.profiles[0].name, "Saber");
    assert_eq!(opened.profiles[1].name, "Leah");
    assert_eq!(
        fs::read_to_string(user.join("profiles.txt")).unwrap(),
        "1\tSaber\n2\tLeah\n"
    );
}
