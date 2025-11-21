from datetime import datetime, timezone
from argparse import ArgumentParser, Namespace
from logging import Logger
import argparse
import logging
from time import sleep
from pkgsecurity.gentoo import GentooSystem
from pkgsecurity.nvd import NVD

def main() -> None:
    parser: ArgumentParser = argparse.ArgumentParser(description="Gentoo CVE checker")
    parser.add_argument("--cvss", type=float, default=0.0, help="CVSS score cutoff (default: 0.0)")
    parser.add_argument("--years", type=int, default=5, help="Exclude CVEs older than this many years (default: 5)")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    args: Namespace = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    logger: Logger = logging.getLogger("pkgsecurity")

    gentoo: GentooSystem = GentooSystem()
    packages = gentoo.get_installed_packages()
    
    logger.info(f"Found {len(packages)} packages with CPEs.")

    # TODO: fix this in tree and remove
    GENTOO_MISTAKES: list[str] = [
        # The headers are just the stable userland API and almost never going to
        # change as a result of kernel CVEs. CPE needs to get removed from the
        # tree there.
        "sys-kernel/linux-headers",

        # Incorrect CPE in metadata.xml, should be gnome:gtk
        "x11-libs/gtk+",
        "gui-libs/gtk",
    ]

    for pkg in packages:
        if pkg['atom'] in GENTOO_MISTAKES:
            continue

        # pkg has 'cpv', 'version', 'cpes' (list)
        for cpe in pkg['cpes']:
            logger.info(f"Checking {pkg['cpv']} with CPE {cpe}")
            
            now: datetime  = datetime.now(timezone.utc)

            try:
                # Search NVD for this CPE
                cves = NVD.search(
                    {
                        "cpeName": f"{cpe}:{pkg['version']}:",
                        "isVulnerable": "",
                    }
                )
                
                for cve in cves:
                    try:
                        _, year, _ = cve['id'].split('-')
                        year: int = int(year)
                        if year< now.year - args.years:
                            continue
                    except (ValueError, IndexError):
                        pass

                    metrics = cve.get('metrics', {})

                    score: float = 0.0
                    # Use the latest CVSS score available for this CVE
                    for key in sorted(metrics.keys(), reverse=True):
                        if key.startswith("cvssMetric"):
                            metric_list = metrics[key]
                            for metric in metric_list:
                                score = max(score, metric.get('cvssData', {}).get('baseScore', 0.0))
                            break
                        
                    if score < args.cvss:
                        continue
                        
                    # Check if our version is vulnerable
                    configurations = cve.get('configurations', [])
                    is_vulnerable = False
                    
                    for config in configurations:
                        nodes = config.get('nodes', [])
                        for node in nodes:
                            if NVD.evaluate_configuration(cpe, node, pkg['version']):
                                is_vulnerable = True
                                break
                        if is_vulnerable:
                            break
                    
                    if is_vulnerable:
                        print(f"VULNERABLE: {pkg['cpv']} ({cpe}) - {cve['id']} (CVSS: {score})")
                        # print(f"  {cve.get('descriptions', [{'value': ''}])[0]['value']}")

                # The public rate limit (without an API key)
                # is 5 requests in a rolling 30 second window
                sleep(30 / 5 + 1)

            except Exception as e:
                logger.info(f"Error checking {pkg['cpv']}: {e}")

if __name__ == "__main__":
    main()
