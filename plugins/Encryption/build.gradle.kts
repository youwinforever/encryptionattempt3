version = "1.0.0" // Increment this to trigger an update
description = "Encrypts DMs/channels with a shared password. Compatible with the BetterDiscord 'Encryption' plugin by hmerritt."

aliucord {
    changelog.set(
        """
        # 1.0.0
        * First release: per-channel password, /encryption command, auto encrypt + decrypt
        """.trimIndent(),
    )
    deploy.set(false)
}
