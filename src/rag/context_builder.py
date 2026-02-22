# src/rag/context_builder.py
from typing import Dict, List, Any, Optional
from loguru import logger
import json
import tiktoken

class ContextBuilder:
    """Builds optimized context for LLM with RAG"""
    
    def __init__(self, rag_engine):
        self.rag_engine = rag_engine
        self.tokenizer = tiktoken.get_encoding("cl100k_base")
        self.max_tokens = 7000  # Keep under 8k limit
        self.reserved_tokens = 1000  # Reserve for agent response
        
    def count_tokens(self, text: str) -> int:
        """Count tokens in text"""
        return len(self.tokenizer.encode(text))
    
    def truncate_to_token_limit(self, text: str, limit: int) -> str:
        """Truncate text to token limit"""
        tokens = self.tokenizer.encode(text)
        if len(tokens) <= limit:
            return text
        return self.tokenizer.decode(tokens[:limit])
    
    async def get_service_context(self, service: Dict) -> Dict:
        """Build context for a service"""
        context = {
            'service_info': service,
            'cves': [],
            'exploits': [],
            'similar_issues': [],
            'total_tokens': 0
        }
        
        # Get CVEs for this service
        cves = await self.rag_engine.get_cves_for_service(
            service.get('product', ''),
            service.get('version', '')
        )
        context['cves'] = cves[:5]  # Limit to top 5 CVEs
        
        # Get exploits for top CVEs
        if cves:
            top_cve = cves[0].get('cve_id')
            exploits = await self.rag_engine.get_exploits_for_cve(top_cve)
            context['exploits'] = exploits[:3]  # Limit to 3 exploits
        
        # Get similar issues from vector store
        similar = await self.rag_engine.search_similar_issues(
            f"{service.get('product', '')} {service.get('version', '')} exploit"
        )
        context['similar_issues'] = similar[:2]  # Limit to 2 similar issues
        
        # Calculate token count
        context_text = json.dumps(context)
        context['total_tokens'] = self.count_tokens(context_text)
        
        return context
    
    async def build_agent_context(self, agent_name: str, 
                                   data: Dict, 
                                   additional_context: Optional[Dict] = None) -> str:
        """Build optimized context for specific agent"""
        
        # Base context structure
        context_parts = []
        
        # Add agent-specific data
        if agent_name == 'planner':
            context_parts.append(self._build_planner_context(data))
        elif agent_name == 'recon_analyst':
            context_parts.append(self._build_analyst_context(data))
        elif agent_name == 'exploit_researcher':
            context_parts.append(self._build_researcher_context(data))
        elif agent_name == 'strategist':
            context_parts.append(self._build_strategist_context(data))
        elif agent_name == 'reporter':
            context_parts.append(self._build_reporter_context(data))
        
        # Add additional context if provided
        if additional_context:
            context_parts.append(json.dumps(additional_context, indent=2))
        
        # Combine and truncate
        full_context = "\n\n".join(context_parts)
        token_count = self.count_tokens(full_context)
        
        if token_count > self.max_tokens:
            logger.warning(f"Context too large ({token_count} tokens), truncating")
            full_context = self.truncate_to_token_limit(full_context, self.max_tokens)
        
        return full_context
    
    def _build_planner_context(self, data: Dict) -> str:
        """Build context for planner agent"""
        services = data.get('services', [])
        
        # Format services concisely
        service_lines = []
        for s in services[:10]:  # Limit to 10 services
            service_lines.append(
                f"- {s.get('host')}:{s.get('port')} - {s.get('service')} "
                f"{s.get('product', '')} {s.get('version', '')}"
            )
        
        return f"""Target Services:
{chr(10).join(service_lines)}

Scan Summary:
Total hosts: {len(set(s.get('host') for s in services))}
Total open ports: {len(services)}
"""
    
    def _build_researcher_context(self, data: Dict) -> str:
        """Build context for exploit researcher"""
        services = data.get('services', [])
        cve_data = data.get('cves', [])
        exploit_data = data.get('exploits', [])
        
        context = "Service Details with CVEs:\n"
        
        for i, service in enumerate(services[:5]):  # Limit to 5 services
            context += f"\nService {i+1}: {service.get('product')} {service.get('version')}\n"
            
            # Add CVEs for this service
            service_cves = [c for c in cve_data if c.get('service') == service.get('product')]
            if service_cves:
                context += "Relevant CVEs:\n"
                for cve in service_cves[:3]:
                    context += f"  - {cve.get('cve_id')} (CVSS: {cve.get('cvss')}): {cve.get('description')[:100]}...\n"
            
            # Add exploits
            service_exploits = [e for e in exploit_data if e.get('cve') in [c.get('cve_id') for c in service_cves]]
            if service_exploits:
                context += "Available Exploits:\n"
                for exp in service_exploits[:2]:
                    context += f"  - {exp.get('type')}: {exp.get('id')}\n"
        
        return context