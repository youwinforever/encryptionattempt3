# Aliucord Encryption

Android (Aliucord) port of the BetterDiscord **Encryption** plugin by hmerritt.
It uses the same message format, so a message encrypted on desktop opens on the phone and the other way around,
as long as both sides set the **same password** for that channel.

## Using it

In the DM (or any channel), type:

```
/encryption password:YOUR-SHARED-PASSWORD
```

That stores the password for that channel and turns encryption on. After that:

- Messages you send there are encrypted automatically (they show up as `#!enc/...` to anyone without the password).
- Encrypted messages are decrypted on screen, with a small 🔒 after them.

Other options:

- `/encryption enabled:false` stops encrypting what you send (incoming messages are still decrypted)
- `/encryption enabled:true` turns it back on
- `/encryption` shows the status for the current channel

The password is stored only on the phone, in Aliucord's plugin settings. Slash commands run locally and are never sent to Discord.

## Installing on the phone

1. Download `Encryption.zip` from this repo's **Releases → Latest build**.
2. Move it to `Aliucord/plugins/` in the phone's internal storage (Files app).
3. Fully close and reopen Aliucord, then make sure it's on in Settings → Plugins.

## Building

GitHub Actions builds it on every push (see the Actions tab). The zip is attached to the "latest" release.
