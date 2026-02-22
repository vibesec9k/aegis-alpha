# src/knowledge/graph_builder.py
import networkx as nx
import json
from pathlib import Path
from typing import Dict, List, Optional, Any
from datetime import datetime
import pickle
from loguru import logger

class KnowledgeGraph:
    """Knowledge graph for CVEs, exploits, and relationships"""
    
    def __init__(self, data_path: Path):
        self.data_path = data_path
        self.graph = nx.MultiDiGraph()
        self.graph_path = data_path / "knowledge_graph.pkl"
        
        # Load existing graph if available
        if self.graph_path.exists():
            self.load()
    
    def load(self):
        """Load graph from disk"""
        try:
            with open(self.graph_path, 'rb') as f:
                self.graph = pickle.load(f)
            logger.info(f"Loaded knowledge graph with {self.graph.number_of_nodes()} nodes")
        except Exception as e:
            logger.error(f"Failed to load graph: {e}")
    
    def save(self):
        """Save graph to disk"""
        self.graph_path.parent.mkdir(exist_ok=True)
        with open(self.graph_path, 'wb') as f:
            pickle.dump(self.graph, f)
        logger.info(f"Saved knowledge graph with {self.graph.number_of_nodes()} nodes")
    
    def add_cve(self, cve_id: str, data: Dict):
        """Add CVE node"""
        self.graph.add_node(cve_id, type='CVE', **data)
        
        # Add relationships to CPEs
        for cpe in data.get('configurations', []):
            cpe_id = self._normalize_cpe(cpe)
            if not self.graph.has_node(cpe_id):
                self.graph.add_node(cpe_id, type='CPE')
            self.graph.add_edge(cve_id, cpe_id, relationship='affects')
    
    def add_exploit(self, exploit_id: str, data: Dict):
        """Add exploit node"""
        self.graph.add_node(f"exploit_{exploit_id}", type='exploit', **data)
        
        # Link to CVEs
        for cve in data.get('cves', []):
            if self.graph.has_node(cve):
                self.graph.add_edge(f"exploit_{exploit_id}", cve, relationship='exploits')
    
    def add_metasploit(self, module_path: str, data: Dict):
        """Add Metasploit module"""
        self.graph.add_node(f"msf_{module_path}", type='metasploit', **data)
        
        # Link to CVEs
        for cve in data.get('references', []):
            if cve.startswith('CVE-') and self.graph.has_node(cve):
                self.graph.add_edge(f"msf_{module_path}", cve, relationship='module_for')
    
    def find_cves_for_service(self, product: str, version: str) -> List[Dict]:
        """Find CVEs affecting a specific service version"""
        cpes = self._generate_cpes(product, version)
        results = []
        
        for cpe in cpes:
            # Find all CVEs affecting this CPE
            for cve_node in self.graph.predecessors(cpe):
                if self.graph.nodes[cve_node].get('type') == 'CVE':
                    edge_data = self.graph.get_edge_data(cve_node, cpe)
                    if edge_data and any(e['relationship'] == 'affects' for e in edge_data.values()):
                        cve_data = self.graph.nodes[cve_node]
                        results.append({
                            'cve_id': cve_node,
                            'cvss': cve_data.get('cvss', 0),
                            'description': cve_data.get('description', ''),
                            'published': cve_data.get('published', '')
                        })
        
        # Sort by CVSS score (highest first)
        results.sort(key=lambda x: x.get('cvss', 0), reverse=True)
        return results
    
    def find_exploits_for_cve(self, cve_id: str) -> List[Dict]:
        """Find exploits for a specific CVE"""
        exploits = []
        
        if not self.graph.has_node(cve_id):
            return exploits
        
        # Find exploit nodes connected to this CVE
        for node in self.graph.predecessors(cve_id):
            node_data = self.graph.nodes[node]
            if node_data.get('type') in ['exploit', 'metasploit']:
                edge_data = self.graph.get_edge_data(node, cve_id)
                if edge_data and any(e['relationship'] in ['exploits', 'module_for'] for e in edge_data.values()):
                    exploits.append({
                        'type': node_data.get('type'),
                        'id': node,
                        'data': node_data
                    })
        
        return exploits
    
    def _normalize_cpe(self, cpe: str) -> str:
        """Normalize CPE string to a consistent format"""
        # Basic normalization - can be enhanced
        return cpe.lower().replace(' ', '_')
    
    def _generate_cpes(self, product: str, version: str) -> List[str]:
        """Generate possible CPE strings for a product/version"""
        cpes = []
        
        # Common CPE patterns
        vendors = self._guess_vendor(product)
        
        for vendor in vendors:
            # Exact version
            cpes.append(f"cpe:/a:{vendor}:{product}:{version}")
            # Any version
            cpes.append(f"cpe:/a:{vendor}:{product}:*")
            
            # Try without version if product name contains version
            base_product = product.split()[0] if ' ' in product else product
            cpes.append(f"cpe:/a:{vendor}:{base_product}:{version}")
        
        return list(set(cpes))
    
    def _guess_vendor(self, product: str) -> List[str]:
        """Guess vendor from product name"""
        vendor_map = {
            'apache': ['apache'],
            'nginx': ['nginx', 'f5'],
            'mysql': ['mysql', 'oracle'],
            'postgresql': ['postgresql', 'postgres'],
            'openssh': ['openbsd'],
            'openssl': ['openssl'],
            'php': ['php'],
            'python': ['python'],
            'java': ['oracle'],
            'tomcat': ['apache'],
            'iis': ['microsoft']
        }
        
        product_lower = product.lower()
        for key, vendors in vendor_map.items():
            if key in product_lower:
                return vendors
        
        return [product_lower.split()[0] if ' ' in product_lower else product_lower]