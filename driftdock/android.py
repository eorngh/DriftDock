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


def fingerprint(binary):
    value = binary["signer"]
    return value.lower() if value is not None else None


def signer(candidate, policy, role):
    key, title, target, other = {
        "upload": ("play.signer", "Upload", "upload_cert", "app_cert"),
        "device": ("device.signer", "App signing", "app_cert", "upload_cert"),
    }[role]
    binary = candidate[role]
    actual = fingerprint(binary)
    expected = policy[target].lower()
    field = f"candidate.{role}.signer"
    if actual is None:
        source = "upload file" if role == "upload" else "candidate APK"
        return Check(key, f"{title} certificate", "unknown", provenance(binary),
                     "The signing certificate fingerprint is missing from this record.",
                     f"Collect the signing certificate SHA-256 fingerprint from the {source}.", field)
    # The two roles can intentionally share a certificate.
    if actual == expected:
        return Check(key, f"{title} certificate", "pass", provenance(binary),
                     f"The declared SHA-256 fingerprint matches the {title.lower()} certificate.")
    if actual == policy[other].lower():
        return Check(key, f"{title} certificate", "block", provenance(binary),
                     f"The fingerprint matches policy.{other} but differs from policy.{target}.",
                     f"Check the {title.lower()} record for this release and compare its signer again.",
                     f"{field} / policy.{target}")
    return Check(key, f"{title} certificate", "block", provenance(binary),
                 f"The fingerprint differs from the registered {title.lower()} certificate.",
                 f"Check the {title.lower()} certificate and collect the signer again.",
                 f"{field} / policy.{target}")


def rotation(old, new, lineage):
    key, title = "device.lineage", "Signer continuity"
    evidence = provenance(old) + " / " + provenance(new)
    start, end = fingerprint(old), fingerprint(new)
    if start and start == end:
        if lineage:
            return Check(key, title, "block", evidence, "A rotation was supplied for unchanged signers.",
                         "Reconcile the device observations and the supplied transition.",
                         "candidate.lineage")
        return Check(key, title, "pass", evidence, "The installed and candidate fingerprints agree.")
    # Check each observed endpoint before asking for missing evidence.
    if lineage:
        origin, destination = lineage["from"].lower(), lineage["to"].lower()
        wrong_start = start is not None and start != origin
        wrong_end = end is not None and end != destination
        if wrong_start and wrong_end:
            reason = ("The declared rotation is reversed." if (origin, destination) == (end, start)
                      else "Both rotation endpoints conflict with the observed APK fingerprints.")
            return Check(key, title, "block", evidence, reason,
                         "Check the rotation record from the installed APK to the candidate APK.",
                         "candidate.lineage.from / candidate.lineage.to")
        if wrong_start:
            return Check(key, title, "block", evidence,
                         "The installed APK fingerprint conflicts with the declared rotation start.",
                         ("Recheck the installed APK and the start of the rotation record." if end else
                          "Recheck the rotation record and collect the candidate APK fingerprint."),
                         "current.device.signer / candidate.lineage.from")
        if wrong_end:
            return Check(key, title, "block", evidence,
                         "The candidate APK fingerprint conflicts with the declared rotation end.",
                         ("Recheck the candidate APK and the end of the rotation record." if start else
                          "Recheck the rotation record and collect the installed APK fingerprint."),
                         "candidate.device.signer / candidate.lineage.to")
    if not (start and end):
        if start is None and end is None:
            source, ref = "both APKs", "current.device.signer / candidate.device.signer"
        elif start is None:
            source, ref = "the installed APK", "current.device.signer"
        else:
            source, ref = "the candidate APK", "candidate.device.signer"
        return Check(key, title, "unknown", evidence, "The signer comparison is incomplete.",
                     f"Collect the signing certificate evidence for {source}.", ref)
    if lineage and lineage["verified"]:
        return Check(key, title, "pass", "External verification · declared",
                     "The reported verification covers this exact signer transition.")
    return Check(key, title, "unknown", evidence,
                 ("The declared endpoints match but the rotation is unconfirmed." if lineage else
                  "The device signer changed and no rotation record was supplied."),
                 "Obtain external verification for this exact installed-to-candidate transition.",
                 "candidate.lineage.verified" if lineage else "candidate.lineage")


def android(policy, current, candidate):
    upload, old, new = candidate["upload"], current["device"], candidate["device"]
    for key, name, binary in (("play.package", "Upload", upload),
                              ("device.installed", "Installed app", old),
                              ("device.package", "Candidate APK", new)):
        yield compare(key, name + " identity", provenance(binary), binary["package"],
                      policy["package"], "Application ID matches policy.",
                      "Application ID differs from policy.",
                      "Collect the application ID for the intended variant.")

    yield signer(candidate, policy, "upload")
    yield signer(candidate, policy, "device")
    yield rotation(old, new, candidate.get("lineage"))

    proposed, highest = upload["version_code"], current["highest_play_code"]
    limit = 2_100_000_000
    over_limit = proposed is not None and proposed > limit
    if over_limit:
        status, reason = "block", f"The code exceeds Google's Play limit of {limit:,}."
    elif proposed is None or highest is None:
        status, reason = "unknown", "Upload or Play history is incomplete."
    elif proposed <= highest:
        status, reason = "block", "The upload code does not exceed the highest used Play code."
    else:
        status, reason = "pass", "The upload code exceeds the highest used Play code."
    # A request to increment the code is impossible once the range is exhausted.
    if highest == limit:
        ref = "current.highest_play_code"
        action = ("Recheck the highest used code across all Play tracks. "
                  f"If confirmed, no higher code is available within the Play limit of {limit:,}.")
    elif over_limit:
        ref = "candidate.upload.version_code"
        action = ("Confirm the full Play history. A new code must be above the highest used "
                  f"code and at most {limit:,}.")
    else:
        ref = ""
        action = "Confirm the full Play history and assign a higher code within the limit."
    yield Check("play.version", "New Play version", status,
                provenance(upload) + " / Declared Play history", reason, action, ref)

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
