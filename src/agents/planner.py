# src/agents/planner.py
import json
import aiohttp
from typing import Dict, List, Any
from loguru import logger

class PlannerAgent:
    """Planning agent - creates step-by-step testing plan"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.lmstudio_url = "http://localhost:1234/v1/completions"
        self.system_prompt = """You are a penetration testing planner. Create a JSON step-by-step plan.
Only output valid JSON. Never exceed 2000 tokens."""
        
    async def generate_plan(self, context: Dict) -> Dict:
        """Generate testing plan based on context"""
        
        # Prepare prompt
        user_prompt = self._build_prompt(context)
        
        # Call LMStudio
        response = await self._call_llm(user_prompt)
        
        # Parse response
        try:
            plan = json.loads(response)
        except:
            logger.error(f"Failed to parse planner response: {response}")
            plan = self._fallback_plan(context)
        
        return plan
    
    def _build_prompt(self, context: Dict) -> str:
        """Build prompt for planner"""
        services = context.get('services', [])
        
        prompt = f"""Target Summary:
{json.dumps(services, indent=2)}

Create a step-by-step penetration testing plan. Include specific tools and targets.
Output must be valid JSON with this structure:
{{
    "steps": [
        {{"tool": "nuclei", "args": "-t http/cves/", "target": "IP:port", "priority": "high"}},
        ...
    ],
    "rationale": "Explanation of plan"
}}

Focus on:
1. Critical services first
2. Known vulnerable versions
3. Web applications before network services
"""
        return prompt
    
    async def _call_llm(self, prompt: str) -> str:
        """Call LMStudio API"""
        async with aiohttp.ClientSession() as session:
            payload = {
                "prompt": f"System: {self.system_prompt}\nUser: {prompt}\nAssistant:",
                "max_tokens": 2000,
                "temperature": 0.2,
                "stop": ["User:", "System:"]
            }
            
            try:
                async with session.post(self.lmstudio_url, json=payload) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return data.get('choices', [{}])[0].get('text', '')
            except Exception as e:
                logger.error(f"LLM call failed: {e}")
            
            return json.dumps(self._fallback_plan({}))
    
    def _fallback_plan(self, context: Dict) -> Dict:
        """Fallback plan if LLM fails"""
        steps = []
        for service in context.get('services', []):
            if service.get('service') in ['http', 'https']:
                steps.append({
                    "tool": "nuclei",
                    "args": "-t http/cves/",
                    "target": f"{service['host']}:{service['port']}",
                    "priority": "high"
                })
        
        if not steps:
            steps.append({
                "tool": "nuclei",
                "args": "-t network/",
                "target": context.get('targets', ['unknown'])[0],
                "priority": "medium"
            })
        
        return {
            "steps": steps,
            "rationale": "Fallback plan generated due to LLM unavailability"
        }
    
    