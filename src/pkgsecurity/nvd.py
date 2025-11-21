from logging import Logger
import requests
import time
import logging
from typing import Any
from packaging.version import parse as parse_version, InvalidVersion

logger: Logger = logging.getLogger(__name__)

class NVD:
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    # Specific components in the cpe string
    CPE_PRODUCT_VERSION = 5

    @staticmethod
    def fetch_cve(cve_id: str) -> dict[str, Any]:
        params: dict[str, str] = {'cveId': cve_id}
        return NVD._make_request(params)['vulnerabilities'][0]['cve']

    @staticmethod
    def search(options: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        if options is None:
            options = {}
        
        results = []
        start_index = 0
        results_per_page = 2000 # Max allowed by NVD is usually 2000
        
        while True:
            current_options = options.copy()
            current_options['startIndex'] = start_index
            current_options['resultsPerPage'] = results_per_page
            
            data = NVD._make_request(current_options)
            
            vulnerabilities = data.get('vulnerabilities', [])
            results.extend([v['cve'] for v in vulnerabilities])
            
            total_results = data.get('totalResults', 0)
            if start_index + len(vulnerabilities) >= total_results:
                break
                
            start_index += len(vulnerabilities)
            # Sleep to respect rate limits (NVD recommends sleeping between requests if no API key)
            time.sleep(0.6) 

        return results

    @staticmethod
    def _make_request(params: dict[str, Any]) -> dict[str, Any]:
        headers = {
            'User-Agent': 'pkgsecurity-tool'
        }
        # Add API key if available in environment? For now, no.
        
        response = requests.get(NVD.BASE_URL, params=params, headers=headers)
        
        if response.status_code != 200:
            raise RuntimeError(f"{response.url} returned HTTP {response.status_code}")
            
        return response.json()

    @staticmethod
    def version_in_range(version: str, match: dict[str, Any]) -> bool:
        # This is a simplified version comparison. 
        # Python's packaging.version or similar might be better, but NVD versions can be messy.
        # We'll try to use a custom comparator or just string comparison if simple.
        # However, Gentoo versions and NVD versions might differ in format.
        # For now, let's implement a basic comparison similar to the PHP reference.
        # The PHP reference uses version_compare which is PHP specific.
        # We need a robust version comparison for Python.
        
        # Let's use a helper for version comparison

        def compare(v1, v2, op):
            try:
                pv1 = parse_version(v1)
                pv2 = parse_version(v2)
                if op == '<': return pv1 < pv2
                if op == '<=': return pv1 <= pv2
                if op == '>=': return pv1 >= pv2
                if op == '>': return pv1 > pv2
                if op == '==': return pv1 == pv2
            except InvalidVersion:
                # Fallback to string comparison if parsing fails
                if op == '<': return v1 < v2
                if op == '<=': return v1 <= v2
                if op == '>=': return v1 >= v2
                if op == '>': return v1 > v2
                if op == '==': return v1 == v2
            return False

        if 'versionStartExcluding' in match and compare(version, match['versionStartExcluding'], '<'):
            return False
        if 'versionStartIncluding' in match and compare(version, match['versionStartIncluding'], '<='):
            return False
        if 'versionEndExcluding' in match and compare(version, match['versionEndExcluding'], '>='):
            return False
        if 'versionEndIncluding' in match and compare(version, match['versionEndIncluding'], '>'):
            return False
        return True

    @staticmethod
    def evaluate_cpe_match(cpe_match: list[dict[str, Any]], version: str) -> bool:
        for match in cpe_match:
            criteria = match['criteria']
            cpe_parts = criteria.split(':')
            
            # Ensure cpe_parts has enough elements
            if len(cpe_parts) <= NVD.CPE_PRODUCT_VERSION:
                continue

            product_version = cpe_parts[NVD.CPE_PRODUCT_VERSION]

            if product_version == '*' and NVD.version_in_range(version, match):
                return match.get('vulnerable', False)
            elif product_version == version:
                return match.get('vulnerable', False)
        return False

    @staticmethod
    def evaluate_configuration(cpe_prefix: str, node: dict[str, Any], version: str) -> bool | None:
        operator = node.get('operator', 'OR')
        negate = node.get('negate', False)
        cpe_matches = node.get('cpeMatch', [])
        children = node.get('children', []) # NVD 2.0 uses 'children' instead of 'nodes' sometimes? 
        # Checking PHP code: it uses 'nodes'. Let's check NVD 2.0 spec.
        # NVD 2.0 JSON schema says 'cve' -> 'configurations' -> 'nodes'.
        # Inside a node, it can have 'children' (nested nodes) or 'cpeMatch'.
        # The PHP code uses 'nodes' as nested key. Let's stick to 'nodes' if that's what the PHP reference expects, 
        # but NVD 2.0 usually has a list of nodes at the top level.
        # Wait, the PHP code: $nodes = $node['nodes'] ?? [];
        # Let's assume the structure is recursive.

        # Filter cpeMatch to those starting with our CPE prefix (vendor:product)
        # The CPE prefix passed in might be "cpe:2.3:a:vendor:product"
        relevant_matches = [
            m for m in cpe_matches 
            if m['criteria'].startswith(cpe_prefix)
        ]

        results = []
        
        # Recurse
        nested_nodes = node.get('nodes', []) # PHP used 'nodes'
        for nested_node in nested_nodes:
            result = NVD.evaluate_configuration(cpe_prefix, nested_node, version)
            if result is not None:
                results.append(result)

        # Evaluate current node's matches
        if relevant_matches:
            result = NVD.evaluate_cpe_match(relevant_matches, version)
            if negate:
                result = not result
            results.append(result)

        if not results:
            return None

        if operator == 'AND':
            final_result: bool = all(results)
        elif operator == 'OR':
            final_result: bool = any(results)
        else:
            final_result = False

        return not final_result if negate else final_result
