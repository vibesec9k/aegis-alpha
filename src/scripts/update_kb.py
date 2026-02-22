# scripts/update_kb.py
#!/usr/bin/env python3
"""
Knowledge Base Update Script
Fetches latest CVE data, exploit information, and builds knowledge graph
"""

import asyncio
import aiohttp
import json
from pathlib import Path
import sys
from datetime import datetime, timedelta
from loguru import logger

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.knowledge.graph_builder import KnowledgeGraph
from src.knowledge.vector_store import VectorStore

class KnowledgeBaseUpdater:
    """Updates the knowledge base with latest data"""
    
    def __init__(self):
        self.data_dir = Path("data")
        self.graph = KnowledgeGraph(self.data_dir)
        self.vector_store = VectorStore(self.data_dir / "vector_db")
        
        # API endpoints
        self.nvd_api = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.cisa_kev = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        
    async def update_all(self):
        """Update all knowledge sources"""
        logger.info("Starting knowledge base update")
        
        # Update CVEs from NVD
        await self.update_nvd_cves()
        
        # Update CISA KEV
        await self.update_cisa_kev()
        
        # Index local exploit sources
        self.index_exploitdb()
        self.index_metasploit()
        
        # Save graph
        self.graph.save()
        
        logger.success("Knowledge base update complete")
    
    async def update_nvd_cves(self, days_back: int = 30):
        """Fetch recent CVEs from NVD"""
        logger.info("Fetching CVEs from NVD")
        
        # Calculate date range
        end_date = datetime.now()
        start_date = end_date - timedelta(days=days_back)
        
        params = {
            'startIndex': 0,
            'resultsPerPage': 2000,
            'pubStartDate': start_date.strftime("%Y-%m-%dT%H:%M:%S:000 UTC-00:00"),
            'pubEndDate': end_date.strftime("%Y-%m-%dT%H:%M:%S:000 UTC-00:00")
        }
        
        async with aiohttp.ClientSession() as session:
            while True:
                try:
                    async with session.get(self.nvd_api, params=params) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            
                            for vuln in data.get('vulnerabilities', []):
                                cve = vuln.get('cve', {})
                                self._process_nvd_cve(cve)
                            
                            # Check if more results
                            total = data.get('totalResults', 0)
                            params['startIndex'] += params['resultsPerPage']
                            
                            if params['startIndex'] >= total:
                                break
                                
                            # Rate limiting
                            await asyncio.sleep(6)
                        else:
                            logger.error(f"NVD API error: {resp.status}")
                            break
                            
                except Exception as e:
                    logger.error(f"Error fetching NVD data: {e}")
                    break
    
    def _process_nvd_cve(self, cve_data: Dict):
        """Process and add CVE to knowledge graph"""
        cve_id = cve_data.get('id')
        
        # Extract basic info
        descriptions = cve_data.get('descriptions', [])
        description = next(
            (d.get('value') for d in descriptions if d.get('lang') == 'en'),
            ''
        )
        
        # Get metrics
        metrics = cve_data.get('metrics', {})
        cvss_v3 = metrics.get('cvssMetricV31', [{}])[0].get('cvssData', {})
        cvss_score = cvss_v3.get('baseScore', 0)
        
        # Get configurations (CPEs)
        configurations = []
        for config in cve_data.get('configurations', []):
            for node in config.get('nodes', []):
                for cpe_match in node.get('cpeMatch', []):
                    if cpe_match.get('vulnerable'):
                        configurations.append(cpe_match.get('criteria'))
        
        # Add to graph
        self.graph.add_cve(cve_id, {
            'description': description,
            'cvss': cvss_score,
            'published': cve_data.get('published'),
            'last_modified': cve_data.get('lastModified'),
            'configurations': configurations
        })
        
        logger.debug(f"Added {cve_id} to graph")
    
    async def update_cisa_kev(self):
        """Update CISA Known Exploited Vulnerabilities"""
        logger.info("Fetching CISA KEV catalog")
        
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.cisa_kev) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        
                        for vuln in data.get('vulnerabilities', []):
                            cve_id = vuln.get('cveID')
                            
                            # Add KEV tag to graph node
                            if self.graph.graph.has_node(cve_id):
                                self.graph.graph.nodes[cve_id]['kev'] = True
                                self.graph.graph.nodes[cve_id]['kev_data'] = {
                                    'due_date': vuln.get('dueDate'),
                                    'notes': vuln.get('notes')
                                }
                                
                                logger.debug(f"Marked {cve_id} as KEV")
                                
            except Exception as e:
                logger.error(f"Error fetching CISA KEV: {e}")
    
    def index_exploitdb(self):
        """Index local ExploitDB"""
        logger.info("Indexing ExploitDB")
        
        # Paths for Kali ExploitDB
        exploitdb_paths = [
            "/usr/share/exploitdb/files_exploits.csv",
            "/opt/exploitdb/files_exploits.csv"
        ]
        
        csv_path = None
        for path in exploitdb_paths:
            if Path(path).exists():
                csv_path = path
                break
        
        if not csv_path:
            logger.warning("ExploitDB not found")
            return
        
        import csv
        with open(csv_path, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                exploit_data = {
                    'id': row.get('id'),
                    'file': row.get('file'),
                    'description': row.get('description'),
                    'date': row.get('date'),
                    'author': row.get('author'),
                    'platform': row.get('platform'),
                    'type': row.get('type'),
                    'port': row.get('port')
                }
                
                # Extract CVEs from description (basic)
                import re
                cves = re.findall(r'CVE-\d{4}-\d{4,7}', row.get('description', ''))
                exploit_data['cves'] = cves
                
                self.graph.add_exploit(row.get('id'), exploit_data)
                
                # Add to vector store if description is meaningful
                if len(row.get('description', '')) > 50:
                    self.vector_store.add_exploit_writeup(
                        title=f"ExploitDB-{row.get('id')}: {row.get('description')[:100]}",
                        content=row.get('description'),
                        cves=cves,
                        source="ExploitDB",
                        url=f"https://www.exploit-db.com/exploits/{row.get('id')}"
                    )
    
    def index_metasploit(self):
        """Index local Metasploit modules"""
        logger.info("Indexing Metasploit modules")
        
        # Path for Metasploit modules
        msf_paths = [
            "/usr/share/metasploit-framework/modules/",
            "/opt/metasploit-framework/embedded/framework/modules/"
        ]
        
        modules_dir = None
        for path in msf_paths:
            if Path(path).exists():
                modules_dir = Path(path)
                break
        
        if not modules_dir:
            logger.warning("Metasploit not found")
            return
        
        # Simple recursive search for .rb files
        import re
        for rb_file in modules_dir.rglob("*.rb"):
            try:
                content = rb_file.read_text()
                
                # Extract module info (simplified)
                name_match = re.search(r'name\s+["\'](.+?)["\']', content)
                desc_match = re.search(r'description\s+["\'](.+?)["\']', content)
                cves = re.findall(r'CVE-\d{4}-\d{4,7}', content)
                
                if name_match:
                    module_data = {
                        'path': str(rb_file.relative_to(modules_dir)),
                        'name': name_match.group(1),
                        'description': desc_match.group(1) if desc_match else '',
                        'references': cves
                    }
                    
                    self.graph.add_metasploit(str(rb_file), module_data)
                    
            except Exception as e:
                logger.debug(f"Error parsing {rb_file}: {e}")

async def main():
    updater = KnowledgeBaseUpdater()
    await updater.update_all()

if __name__ == "__main__":
    asyncio.run(main())