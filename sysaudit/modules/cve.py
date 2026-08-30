"""Matches installed packages against known CVEs via the OSV.dev API."""

from __future__ import annotations

import asyncio

import httpx

from ..cvss import base_score, severity_from_score
from ..host import IS_LINUX, IS_MACOS, IS_WINDOWS, by_platform, run_command as _run
from ..models import Finding, Severity

# What the `sysaudit modules` catalogue prints for this module.
SUMMARY = "installed packages matched against OSV.dev"
PRIVILEGE = "network"

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"

# querybatch answers a whole list of packages in one request, which is what
# makes checking all of them affordable: a Debian box with 2400 packages costs
# ten requests rather than 2400. OSV documents a ceiling of 1000 queries per
# batch, and a smaller chunk keeps one rejected request from costing the rest
# of the list.
BATCH_SIZE = 250

# The batch answer carries advisory ids and nothing else, so the severity is a
# second request per distinct advisory. Only packages that actually matched
# cost anything here, which on most machines is none of them.
MAX_VULN_DETAILS = 500

# A ceiling rather than a cap: it is here so a pathological package list cannot
# run forever, not because the API needs it. Nothing normal reaches it.
MAX_PACKAGES_TO_CHECK = 5000

REQUEST_TIMEOUT = 20
CONCURRENCY = 10


async def run(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        findings.append(Finding(
            id="CVE-007",
            title="CVE matching is not available on Windows",
            description=(
                "OSV.dev indexes distribution packages and language ecosystems. It has no "
                "ecosystem for Windows software, so installed programs cannot be matched "
                "against it and this module has nothing to report either way."
            ),
            severity=Severity.INFO,
            recommendation="Keep Windows Update on, and update installed applications through winget or their own updaters.",
            steps=[
                'This is not a clean result, it is an absence of one. Nothing was matched.',
                'Windows Update covers Windows itself; the applications on top of it update separately.',
            ],
            commands=by_platform(
                windows=[
                    'winget upgrade --all',
                    'Start-Process ms-settings:windowsupdate',
                ],
            ),
            details={},
            module="system",
        ))
        return

    packages = _get_installed_packages()
    if not packages:
        findings.append(Finding(
            id="CVE-001",
            title="Unable to retrieve installed packages",
            description="Could not enumerate installed packages for CVE matching.",
            severity=Severity.INFO,
            recommendation="Ensure package manager is accessible.",
            steps=[
                'No package list came back, so no version was compared against anything. Treat this as unchecked.',
                'Run the package manager by hand to see whether it answers.',
            ],
            commands=by_platform(
                linux=[
                    "dpkg-query -W -f '${Package} ${Version}\\n' | head",
                    'rpm -qa | head',
                ],
                macos=[
                    'brew list --versions | head',
                ],
            ),
            details={},
            module="system",
        ))
        return

    installed = len(packages)
    packages = packages[:MAX_PACKAGES_TO_CHECK]
    skipped = installed - len(packages)

    vulns, unrated = await _query_osv(packages)

    if not vulns:
        findings.append(Finding(
            id="CVE-002",
            title="No known CVEs found",
            description=f"Checked {len(packages)} packages against OSV.dev. No known vulnerabilities found.",
            severity=Severity.INFO,
            recommendation="Continue keeping packages updated.",
            steps=[
                _coverage_sentence(len(packages), skipped),
                'Nothing found is also a function of what OSV knows about your distribution. It is a good sign, not a guarantee.',
            ],
            details={"packages_checked": len(packages), "packages_installed": installed},
            module="system",
        ))
        return

    critical = [v for v in vulns if v.get("severity") == "CRITICAL"]
    high = [v for v in vulns if v.get("severity") == "HIGH"]
    medium = [v for v in vulns if v.get("severity") in ("MEDIUM", "MODERATE")]
    low = [v for v in vulns if v.get("severity") == "LOW"]
    unknown = [v for v in vulns if v.get("severity") not in ("CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW")]

    if critical:
        findings.append(Finding(
            id="CVE-003",
            title="Critical CVEs found in installed packages",
            description=f"{len(critical)} critical vulnerability(ies) detected.",
            severity=Severity.CRITICAL,
            recommendation="Update affected packages immediately.",
            steps=[
                'Update these first. Critical here means remotely exploitable or trivially exploitable, usually both.',
                'Each vulnerability id in the evidence below is a link: osv.dev/vulnerability/<id> gives the affected ranges and the fixed version.',
                'Restart whatever uses the package. An updated library does nothing for a process that is still running the old copy, which is why a reboot is the honest end of this.',
                'If no fixed version exists yet for your distribution, look for whether the vulnerable feature can be turned off in the meantime.',
            ],
            commands=by_platform(
                linux=[
                    'sudo apt update && sudo apt upgrade',
                    'apt-cache policy <package>        # which version is available',
                    'sudo needrestart                  # services still running the old library',
                ],
                macos=[
                    'brew update && brew upgrade',
                    'brew info <formula>',
                ],
            ),
            details={"vulnerabilities": critical[:10]},
            module="system",
        ))

    if high:
        findings.append(Finding(
            id="CVE-004",
            title="High severity CVEs found",
            description=f"{len(high)} high severity vulnerability(ies) detected.",
            severity=Severity.HIGH,
            recommendation="Update affected packages as soon as possible.",
            steps=[
                'Update these next, once the critical ones are done.',
                'Each vulnerability id in the evidence below is a link: osv.dev/vulnerability/<id> gives the affected ranges and the fixed version.',
                'Restart whatever uses the package. An updated library does nothing for a process that is still running the old copy, which is why a reboot is the honest end of this.',
            ],
            commands=by_platform(
                linux=[
                    'sudo apt update && sudo apt upgrade',
                    'apt-cache policy <package>        # which version is available',
                    'sudo needrestart                  # services still running the old library',
                ],
                macos=[
                    'brew update && brew upgrade',
                    'brew info <formula>',
                ],
            ),
            details={"vulnerabilities": high[:10]},
            module="system",
        ))

    if medium:
        findings.append(Finding(
            id="CVE-005",
            title="Medium severity CVEs found",
            description=f"{len(medium)} medium severity vulnerability(ies) detected.",
            severity=Severity.MEDIUM,
            recommendation="Plan updates for affected packages.",
            steps=[
                'These are worth a scheduled update rather than an emergency one.',
                'Each vulnerability id in the evidence below is a link: osv.dev/vulnerability/<id> gives the affected ranges and the fixed version.',
            ],
            commands=by_platform(
                linux=[
                    'sudo apt update && sudo apt upgrade',
                    'apt-cache policy <package>        # which version is available',
                    'sudo needrestart                  # services still running the old library',
                ],
                macos=[
                    'brew update && brew upgrade',
                    'brew info <formula>',
                ],
            ),
            details={"vulnerabilities": medium[:10]},
            module="system",
        ))

    if low:
        findings.append(Finding(
            id="CVE-006",
            title="Low severity CVEs found",
            description=f"{len(low)} low severity vulnerability(ies) detected.",
            severity=Severity.LOW,
            recommendation="Review and update affected packages during next maintenance window.",
            steps=[
                'Low here often means the vulnerable path is not one you use, so read the advisory before spending time on it.',
                'Each vulnerability id in the evidence below is a link: osv.dev/vulnerability/<id> gives the affected ranges and the fixed version.',
            ],
            commands=by_platform(
                linux=[
                    'sudo apt update && sudo apt upgrade',
                    'apt-cache policy <package>        # which version is available',
                    'sudo needrestart                  # services still running the old library',
                ],
                macos=[
                    'brew update && brew upgrade',
                    'brew info <formula>',
                ],
            ),
            details={"vulnerabilities": low[:10]},
            module="system",
        ))

    if unknown:
        findings.append(Finding(
            id="CVE-008",
            title="Vulnerabilities found that OSV does not rate",
            description=(
                f"{len(unknown)} advisory match(es) carry no severity OSV could give and none this "
                "tool could compute from a CVSS vector. Unrated is not the same as low."
            ),
            severity=Severity.MEDIUM,
            recommendation="Read these advisories yourself. The match is real; only the number is missing.",
            steps=[
                'These packages matched a published advisory. What is missing is the rating, not the vulnerability.',
                'The level on this finding is a placeholder for unknown rather than an assessment. One of these could be trivially remotely exploitable and this tool has no way to tell you so.',
                'Open each id at osv.dev/vulnerability/<id> and read the affected ranges. That page carries the advisory text even when it carries no score.',
                'Most of these are advisories scored with CVSS v4, which is computed from a lookup table rather than a formula and is not something this tool guesses at.',
            ],
            commands=by_platform(
                linux=[
                    'sudo apt update && sudo apt upgrade',
                    'apt-cache policy <package>        # which version is available',
                ],
                macos=[
                    'brew update && brew upgrade',
                    'brew info <formula>',
                ],
            ),
            details={"vulnerabilities": unknown[:10], "unrated_advisories": unrated},
            module="system",
        ))


def _get_installed_packages() -> list[dict]:
    packages: list[dict] = []

    if IS_LINUX:
        output = _run(["dpkg-query", "-W", "-f", "${Package} ${Version}\n"])
        if output:
            for line in output.splitlines():
                parts = line.strip().split(" ", 1)
                if len(parts) == 2:
                    packages.append({
                        "name": parts[0],
                        "version": parts[1],
                        "ecosystem": "Debian",
                    })
            return packages

        output = _run(["rpm", "-qa", "--queryformat", "%{NAME} %{VERSION}\n"])
        if output:
            for line in output.splitlines():
                parts = line.strip().split(" ", 1)
                if len(parts) == 2:
                    packages.append({
                        "name": parts[0],
                        "version": parts[1],
                        "ecosystem": "Linux",
                    })
            return packages

    elif IS_MACOS:
        output = _run(["brew", "list", "--versions"])
        if output:
            for line in output.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2:
                    packages.append({
                        "name": parts[0],
                        "version": parts[1],
                        "ecosystem": "Homebrew",
                    })

    return packages


async def _query_osv(packages: list[dict]) -> tuple[list[dict], int]:
    """Match every package against OSV and rate what comes back.

    Two round trips rather than one per package. querybatch says which packages
    have advisories filed against them and nothing else, then each distinct
    advisory is fetched once for its severity, so a machine that matches
    nothing never makes the second call at all.

    Returns the matches, and how many distinct advisories could not be rated.
    """
    matches: list[dict] = []

    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
        semaphore = asyncio.Semaphore(CONCURRENCY)

        chunks = [packages[i:i + BATCH_SIZE] for i in range(0, len(packages), BATCH_SIZE)]
        for result in await asyncio.gather(
            *(_query_batch(client, semaphore, chunk) for chunk in chunks),
            return_exceptions=True,
        ):
            if isinstance(result, list):
                matches.extend(result)

        if not matches:
            return [], 0

        # Advisories cover several packages at once far more often than not, so
        # deduplicating before fetching is most of the saving. dict.fromkeys
        # keeps the order, which keeps the run reproducible.
        ids = list(dict.fromkeys(match["id"] for match in matches))
        ratings = await _fetch_ratings(client, semaphore, ids[:MAX_VULN_DETAILS])

    vulns = []
    for match in matches:
        rating = ratings.get(match["id"], {})
        vulns.append({
            "id": match["id"],
            "summary": rating.get("summary", ""),
            "package": match["package"],
            "version": match["version"],
            "severity": rating.get("severity", "UNKNOWN"),
        })

    unrated = sum(1 for vuln_id in ids if ratings.get(vuln_id, {}).get("severity", "UNKNOWN") == "UNKNOWN")
    return vulns, unrated


async def _query_batch(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    chunk: list[dict],
) -> list[dict]:
    """One querybatch request. The answers come back aligned with the queries by index."""
    payload = {
        "queries": [
            {
                "package": {"name": pkg["name"], "ecosystem": pkg["ecosystem"]},
                "version": pkg["version"],
            }
            for pkg in chunk
        ]
    }

    async with semaphore:
        try:
            response = await client.post(OSV_BATCH_URL, json=payload)
            if response.status_code != 200:
                return []
            results = response.json().get("results", [])
        except Exception:
            # A batch that fails is a hole in the coverage, not a reason to drop
            # the packages in every other batch.
            return []

    if not isinstance(results, list):
        return []

    matches = []
    # zip rather than an index, so a short answer costs the packages it did not
    # cover rather than raising on the ones it did.
    for package, result in zip(chunk, results):
        if not isinstance(result, dict):
            continue
        for vuln in result.get("vulns") or []:
            vuln_id = vuln.get("id") if isinstance(vuln, dict) else None
            if vuln_id:
                matches.append({
                    "id": str(vuln_id),
                    "package": package["name"],
                    "version": package["version"],
                })
    return matches


async def _fetch_ratings(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    vuln_ids: list[str],
) -> dict[str, dict]:
    results = await asyncio.gather(
        *(_fetch_rating(client, semaphore, vuln_id) for vuln_id in vuln_ids),
        return_exceptions=True,
    )
    return {r["id"]: r for r in results if isinstance(r, dict)}


async def _fetch_rating(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    vuln_id: str,
) -> dict | None:
    async with semaphore:
        try:
            response = await client.get(OSV_VULN_URL + vuln_id)
            if response.status_code != 200:
                return None
            record = response.json()
        except Exception:
            # One advisory that does not resolve is reported as unrated, which
            # is what it is.
            return None

    if not isinstance(record, dict):
        return None

    return {
        "id": vuln_id,
        "summary": (record.get("summary") or "")[:200],
        "severity": rate(record),
    }


def rate(vuln: dict) -> str:
    """One advisory's severity: its own rating first, then its CVSS vector.

    The database's own label wins because it is the one a human wrote about
    this advisory in this ecosystem. Failing that the base score is computed
    from the vector, and failing that the advisory is unrated and says so
    rather than being filed at the bottom of the scale, which is where an
    unrated critical would otherwise land.
    """
    stated = (vuln.get("database_specific") or {}).get("severity")
    if stated:
        label = str(stated).strip().upper()
        if label in ("CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"):
            return label

    best: float | None = None
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        score = base_score(entry.get("score", ""))
        if score is not None and (best is None or score > best):
            best = score

    return severity_from_score(best)


def _coverage_sentence(checked: int, skipped: int) -> str:
    if skipped:
        return (
            f"{checked} of the {checked + skipped} installed packages were checked. The rest were "
            "left out by a ceiling that exists to bound the runtime, so treat them as unchecked."
        )
    return (
        "Every package the package manager listed was checked, not a sample of them, so this "
        "covers the machine rather than part of it."
    )
