from argparse import ArgumentParser, Namespace


from logging import Logger
import argparse
import logging
from time import sleep
from pkgsecurity.gentoo import GentooSystem
from pkgsecurity.nvd import NVD

def main() -> None:
    parser: ArgumentParser = argparse.ArgumentParser(description="Gentoo Package Security Tool")
    parser.add_argument("--cvss", type=float, default=0.0, help="CVSS score cutoff (default: 0.0)")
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

    for pkg in packages:
        # pkg has 'cpv', 'version', 'cpes' (list)
        for cpe in pkg['cpes']:
            logger.info(f"Checking {pkg['cpv']} with CPE {cpe}")
            
            try:
                # Search NVD for this CPE
                cves = NVD.search({
                    "cpeName": f"{cpe}:{pkg['version']}:*:*:*:*:*:*:*",
                })
                
                for cve in cves:
                    cve_id = cve['id']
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
                        print(f"VULNERABLE: {pkg['cpv']} ({cpe}) - {cve_id} (CVSS: {score})")
                        # print(f"  {cve.get('descriptions', [{'value': ''}])[0]['value']}")

                # The public rate limit (without an API key)
                # is 5 requests in a rolling 30 second window
                sleep(30 / 5 + 1)

            except Exception as e:
                logger.error(f"Error checking {pkg['cpv']}: {e}")

if __name__ == "__main__":
    main()
