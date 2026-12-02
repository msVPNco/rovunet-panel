# Android enrollment for signed Slipstream trust

Use the panel's opt-in subscription v2 renderer. On an installation where it is already initialized, enable it before enrolling clients. Run as the panel administrator with the exact HTTPS origin used in the Android subscription URL:

    rovunet subscription-v2 trust-enrollment https://panel.example.org

Import the JSON printed by the command in Android's signed trust enrollment over a trusted channel. Existing legacy subscription URLs can stay in use. Enrolled Android clients retrieve the signed companion at the v2 route. Repeating the command for the same origin yields the same public identity.

Keep the private config-adjacent .trust-signing-key file in protected backups with the v2 revision authority. An ordinary upgrade preserves the key. If the key is replaced after loss or compromise, revoke the old enrollment and explicitly enroll the replacement through a trusted channel. Clients never accept an automatically substituted key. Keep a current authority checkpoint. Reverting to a binary that predates signed trust can discard the trust revision fields on a subsequent status write.

A certificate that fails validation is omitted when another authorized Slipstream certificate remains usable. If all applicable Slipstream certificates fail, the companion reports an error. The original profile feed keeps its existing format. The individual native tunnel still requires its own usable server and certificate.
