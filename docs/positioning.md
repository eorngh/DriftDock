# What happens to the installed app?

The new Android shell uses `orders.v2`. An older shell still needs `orders.v1`.
Both open the same live site. Can the team change that site and its backend
while the older shell is still installed?

DriftDock checks the candidate against **both** the release policy and the
dependencies recorded for older clients. These examples keep the Android
metadata identical, including the manually supplied certificate fingerprints.

| Example | Evidence for the older shell | Decision |
| --- | --- | --- |
| [Red](../examples/red.json) | The candidate explicitly marks `orders.v1` missing, even though someone confirmed older-client compatibility. | Block. The specific missing dependency overrides the general assurance. |
| [Unknown](../examples/unknown.json) | A partial inventory omits `orders.v1`. Cache and rollback evidence is also missing, and the web hashes use different representations. | Collect evidence. The omission alone cannot establish absence. |
| [Green](../examples/green.json) | Both operations are marked compatible, required paths remain available, and the team confirms the handoff. | Configured checks pass. The changed name of an optional JavaScript bundle alone says nothing about feature loss. |

## Where other tools fit

The comparison below covers the workflows in each project's README. Use
these tools separately to gather evidence or prepare a release.

| Tool | Useful companion task |
| --- | --- |
| [siglock](https://github.com/ebubekirb/siglock#how-it-works) | Extract a certificate fingerprint from an APK or AAB and compare it with a known value. |
| [Android Release Core](https://github.com/one-impossible-thing/android-release-core#prepare-a-google-play-handoff) | Verify signatures with platform tools, stage artifacts, check hosted downloads or observe a device launch. |
| [Bubblewrap](https://github.com/GoogleChromeLabs/bubblewrap/blob/main/packages/cli/README.md#fingerprint) | Build a Trusted Web Activity (TWA), manage fingerprints for Digital Asset Links and generate the association file. |

DriftDock's contribution is the offline comparison across these release
surfaces. It explains how an Android candidate can satisfy its own checks
while the shared backend breaks an older client.

## Platform behavior and audit policy

**Signing and updates.** [Play App Signing](https://developer.android.com/studio/publish/app-signing)
uses the upload certificate to identify the uploader and the app signing
key to sign distributed APKs. The two roles can use the same key.
[Android update checks](https://developer.android.com/google/play/app-updates)
allow an equal version code, require the same application ID and require a
matching certificate or valid proof of rotation. DriftDock leaves a signer
change unresolved without explicit evidence of verified lineage.

**New uploads.** [Android's versioning guide](https://developer.android.com/studio/publish/versioning)
prohibits reusing a Play version code and describes exceptions to increasing
order for multiple APKs. DriftDock adopts a conservative single-sequence
policy. Each new upload must exceed the highest reported Play code.

**Hosting.** [Firebase's version file listing](https://firebase.google.com/docs/reference/hosting/rest/v1beta1/sites.versions.files/list)
includes paths, hashes and upload status. Check the version, status filter
and all pages before declaring an inventory complete. An uploaded file alone
does not establish what a live URL serves. The [Hosting REST deployment guide](https://firebase.google.com/docs/hosting/api-deploy)
computes SHA-256 over gzip bytes. A comparison with raw bytes remains unknown.

**Shared origin.** [A TWA displays web content in the browser](https://developer.chrome.com/docs/android/trusted-web-activity).
A Play test track alone cannot isolate a shared live URL.
[A new service worker can wait while the old worker controls open pages](https://web.dev/articles/service-worker-lifecycle).
DriftDock therefore requires explicit evidence for older clients, cache
handoff and rollback. It does not exercise those scenarios, verify Digital
Asset Links or authenticate signatures. A pass establishes consistency with
the supplied evidence and gives no guarantee of store approval or production readiness.
