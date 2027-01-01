use super::*;

#[test]
fn mixed_upgrade_manifest_never_removes_protected_descendants_by_default() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let home = temp.path().join("user");
    let applications = temp.path().join("Applications");
    let roots = Roots {
        data: vec![home.join(".lico"), home.join(".lico-up")],
        machine: Some(Machine {
            home: home.clone(),
            applications,
            #[cfg(unix)]
            temporary: temp.path().join("tmp"),
        }),
    };
    let files = [
        "Applications/Lico.app/Contents/lico",
        "Applications/LicoUp.app/Contents/licoup",
        "user/Applications/Lico.app/Contents/lico",
        "user/.local/bin/licoup",
        "user/Library/Caches/com.licoland.licoup/cache",
        "user/Library/LaunchAgents/land.lico.licoup.desktop.plist",
        "user/.lico-up/daemon.lock",
        "user/.lico/client-state/orditela/slots/project/slot-0/build-cache/file",
        "user/.lico/client-state/conversation-runtime/endpoint-token",
        "user/Library/Application Support/LicoUp/runtime/old.sock",
    ];
    let keep = [
        "user/.lico/stores/telostate/telostate.sqlite3",
        "user/.lico/client-state/orditela/slots/project/slot-0/workspace/file",
        "user/Library/Application Support/LicoUp/conversations.db",
        "user/Library/Application Support/LicoUp/custody/vault",
        "user/.lico-up/credentials/key",
        "user/.lico/extension-custody/remote-token",
        "user/Library/Caches/com.other.app/file",
        "user/Library/Application Support/LicoUp/unknown",
    ];
    for name in files.iter().chain(&keep) {
        let file = temp.path().join(name);
        fs::create_dir_all(file.parent().unwrap())?;
        fs::write(file, b"fixture")?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(temp.path().join(keep[0]), home.join(".local/bin/lico"))?;
    let mut plan = manifest::scan(&roots, &Selection::default())?;
    assert!(plan.iter().all(|e| e.path.starts_with(temp.path())));
    for category in [
        Category::Application,
        Category::LegacyResidue,
        Category::CachesAndRuntime,
        Category::PersonalConversations,
        Category::CredentialsAndCustody,
    ] {
        assert!(plan.iter().any(|e| e.category == category && e.bytes == 7));
    }
    assert!(files.iter().all(|name| temp.path().join(name).exists()));
    // No system trash or OS vault calls in a virtual machine fixture.
    remove_selected(&mut plan, false);
    assert!(files.iter().all(|name| !temp.path().join(name).exists()));
    assert!(keep.iter().all(|name| temp.path().join(name).is_file()));
    #[cfg(unix)]
    assert!(!home.join(".local/bin/lico").is_symlink());
    Ok(())
}

#[cfg(unix)]
#[test]
fn linked_parent_substituted_after_preview_blocks_removal() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("data");
    let outside = temp.path().join("outside");
    fs::create_dir_all(root.join("client-state/cache"))?;
    fs::create_dir_all(outside.join("cache"))?;
    let roots = Roots {
        data: vec![root.clone()],
        machine: None,
    };
    let mut entries = manifest::scan(&roots, &Selection::default())?;
    fs::rename(root.join("client-state"), root.join("moved"))?;
    std::os::unix::fs::symlink(&outside, root.join("client-state"))?;
    remove_selected(&mut entries, false);
    assert!(matches!(entries[0].status, Status::Failed));
    assert!(outside.join("cache").is_dir());
    Ok(())
}
