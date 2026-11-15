# DNS verification anti-reflection candidate

This is the review28 candidate contract, not a claim about deployed v2.0.2.
Current client compatibility must be demonstrated before publication. Feed1,
native33 fields, subscription tokens, credentials and account/period/item IDs
do not change. Normal tunnel queries do not consume the verification budget.

The existing nonce/public-identity HMAC identifies a configured verification
route. Public tunnel keys and certificate fingerprints are not authentication
secrets. They cannot authorize a large spoofable UDP response.

Every UDP verification reply is at most the incoming DNS message length.
An otherwise valid probe whose answer would exceed that bound receives QR+TC,
the original transaction ID and question, with zero answer/authority/additional
counts. Its receiver retries DNS over TCP or reports verification unavailable.
There is no fallback that enables amplification or disables verification.

TCP retains the existing TXT HMAC response: HMAC-SHA256(identity, nonce||0x01),
with padding. UDP probes can retain that answer by padding the query itself
using EDNS option12 to cover the intended wire response size. A resolver may
strip padding, so clients must handle TC explicitly. A TCP fallback success
proves reachability/identity consistency; it does **not** prove UDP MTU.
Only an actual padded UDP response can count as a successful UDP size probe.

The request nonce remains16 bytes; its final two bytes carry the existing
desired response size. The response's first32 TXT data bytes retain the same
HMAC. No new parser version, private shared key, session API or device limit
is introduced. Verification failure is not proof that unrelated tunnel
payload is unavailable. Preserve the previous valid client profile on failure.

The candidate additionally limits recognized probes per source (IPv6 /64),
global request rate and global verification response bytes. Source state is
bounded and expires; proof-invalid normal tunnel traffic is forwarded as
before. These limits supplement the non-amplification invariant, not replace it.

Acceptance requires: small UDP query requests4096 but receives no larger TC;
same query over TCP retains the HMAC; a valid padded UDP query retains the HMAC
within its own wire length; arbitrary query sizes do not panic; separate
sources recover after rate limits; real old-client refresh/connection stays
usable and diagnostics distinguish TCP fallback from successful UDP MTU.
