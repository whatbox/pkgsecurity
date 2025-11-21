from logging import Logger


import os
import xml.etree.ElementTree as ET
import logging
from xml.etree.ElementTree import Element
from xml.etree.ElementTree import Element, ElementTree
import portage
from typing import Any

logger: Logger = logging.getLogger(__name__)

class GentooSystem:
    def __init__(self):
        self.db = portage.db[portage.root]["vartree"].dbapi
        self.portdb = portage.db[portage.root]["porttree"].dbapi

    def get_installed_packages(self) -> list[dict[str, Any]]:
        """
        Returns a list of dicts with keys: 'cpv', 'atom', 'version', 'cpes'
        """
        packages = []
        cpvs = self.db.cpv_all()
        for cpv in cpvs:
            # cpv: sys-kernel/gentoo-sources-6.1.57
            # catpkgsplit returns (category, package, version, revision)
            # e.g. ('sys-kernel', 'gentoo-sources', '6.1.57', 'r1')
            split = portage.catpkgsplit(cpv)
            if not split:
                continue

            cat, pkg, ver, rev = split

            # For NVD comparison, we usually want the upstream version.
            # Revisions (-r1) are Gentoo specific patches.
            # Sometimes they fix vulnerabilities, sometimes they don't.
            # But for "upstream vulnerabilities", we usually check the base version.
            # However, if we want to be safe, we report it.
            # Let's store the base version for now.

            # Find metadata.xml
            # We need the package atom without version to find the directory in the repo
            # But portdb.findname(cpv) is the best way to find the ebuild.

            ebuild_path = self.portdb.findname(cpv)

            cpes = []
            if ebuild_path:
                package_dir = os.path.dirname(ebuild_path)
                metadata_path = os.path.join(package_dir, "metadata.xml")
                if os.path.exists(metadata_path):
                    cpes = self._parse_metadata_cpes(metadata_path)

            if cpes:
                packages.append({
                    'cpv': cpv,
                    'atom': f"{cat}/{pkg}",
                    'version': ver, # Upstream version
                    'full_version': f"{ver}-{rev}" if rev != "r0" else ver,
                    'cpes': cpes
                })
            
        return packages

    def _parse_metadata_cpes(self, metadata_path: str) -> list[str]:
        cpes = []
        try:
            tree: ElementTree[Element[str]] = ET.parse(metadata_path)
            root: Element[str] = tree.getroot()
            # metadata.xml structure:
            # <pkgmetadata>
            #   <upstream>
            #     <remote-id type="cpe">cpe:/a:vendor:product</remote-id>
            #   </upstream>
            # </pkgmetadata>
            
            for upstream in root.findall('upstream'):
                for remote_id in upstream.findall('remote-id'):
                    if remote_id.get('type') == 'cpe':
                        cpe_text: str | None = remote_id.text
                        if cpe_text:
                            # Normalize CPE to 2.3 format if it is 2.2
                            if cpe_text.startswith('cpe:/'):
                                # cpe:/a:vendor:product -> cpe:2.3:a:vendor:product
                                cpe_text: str = 'cpe:2.3:' + cpe_text[5:]
                            cpes.append(cpe_text)
        except Exception as e:
            logger.warning(f"Failed to parse {metadata_path}: {e}")
        return cpes
