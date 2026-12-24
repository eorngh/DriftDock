"""Independent Play and installed-device constraints for a single release."""

from .result import Check


def provenance(binary):
    return ("Manual declaration" if binary["source"] == "manual"
            else "External tool result · supplied")


def compare(key, title, evidence, actual, expected, match, conflict, action):
    if actual is None or expected is None:
        return Check(key, title, "unknown", evidence, "A comparison value is absent.", action)
    if actual == expected:
        return Check(key, title, "pass", evidence, match)
    return Check(key, title, "block", evidence, conflict, action)


def signer(key, binary, expected, role):
    return compare(key, f"{role} certificate", provenance(binary),
                   (binary["signer"] or "").lower() or None, expected.lower(),
                   f"The declared SHA-256 fingerprint matches the {role.lower()} certificate.",
                   f"The fingerprint differs from the registered {role.lower()} certificate.",
                   f"Check the {role.lower()} certificate and collect the signer again.")


def rotation(old, new, lineage):
    key, title = "device.lineage", "Signer continuity"
    evidence = provenance(old) + " / " + provenance(new)
    start, end = [(b["signer"] or "").lower() for b in (old, new)]
    if start and start == end:
        if lineage:
            return Check(key, title, "block", evidence, "A rotation was supplied for unchanged signers.",
                         "Reconcile the device observations and the supplied transition.")
        return Check(key, title, "pass", evidence, "The installed and candidate fingerprints agree.")
    if not (start and end):
        reason = "Both device fingerprints are needed to assess a transition."
    elif lineage and (lineage["from"].lower(), lineage["to"].lower()) != (start, end):
        return Check(key, title, "block", "Supplied transition",
                     "The supplied transition does not bind these signers in this order.",
                     "Check the installed and candidate endpoints of the rotation.")
    elif lineage and lineage["verified"]:
        return Check(key, title, "pass", "External verification · declared",
                     "The reported verification covers this exact signer transition.")
    else:
        reason = "The device signer changed without confirmed proof of rotation."
    return Check(key, title, "unknown", evidence, reason,
                 "Supply both fingerprints and external verification for any rotation.")


def android(policy, current, candidate):
    upload, old, new = candidate["upload"], current["device"], candidate["device"]
    for key, name, binary in (("play.package", "Upload", upload),
                              ("device.installed", "Installed app", old),
                              ("device.package", "Candidate APK", new)):
        yield compare(key, name + " identity", provenance(binary), binary["package"],
                      policy["package"], "Application ID matches policy.",
                      "Application ID differs from policy.",
                      "Collect the application ID for the intended variant.")

    yield signer("play.signer", upload, policy["upload_cert"], "Upload")
    yield signer("device.signer", new, policy["app_cert"], "App signing")
    yield rotation(old, new, candidate.get("lineage"))

    proposed, highest = upload["version_code"], current["highest_play_code"]
    if proposed is not None and proposed > 2_100_000_000:
        status, reason = "block", "The code exceeds Google's Play limit of 2,100,000,000."
    elif proposed is None or highest is None:
        status, reason = "unknown", "Upload or Play history is incomplete."
    elif proposed <= highest:
        status, reason = "block", "The upload code does not exceed the highest used Play code."
    else:
        status, reason = "pass", "The upload code exceeds the highest used Play code."
    yield Check("play.version", "New Play version", status,
                provenance(upload) + " / Declared Play history", reason,
                "Confirm the full Play history and assign a higher code within the limit.")

    if old["version_code"] is None or new["version_code"] is None:
        status, reason = "unknown", "The device version comparison is incomplete."
    elif new["version_code"] < old["version_code"]:
        status, reason = "block", "The candidate would downgrade the installed app."
    elif new["version_code"] == old["version_code"]:
        status, reason = "pass", "Equal codes meet the device floor. Play may not offer this update."
    else:
        status, reason = "pass", "The candidate code is higher than the installed code."
    yield Check("device.version", "Device version floor", status,
                provenance(old) + " / " + provenance(new), reason,
                "Compare the APK code with the installed code and avoid downgrades.")
    yield compare("device.release", "Release alignment", provenance(upload) + " / " + provenance(new),
                  proposed, new["version_code"], "Upload and candidate APK version codes agree.",
                  "Upload and candidate APK describe different version codes.",
                  "Collect the APK for this upload and variant.")
