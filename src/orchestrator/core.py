# src/orchestrator/core.py
import asyncio
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
import yaml
from loguru import logger

from src.orchestrator.tool_executor import ToolExecutor
from src.orchestrator.state_manager import StateManager
from src.agents.planner import PlannerAgent
from src.agents.recon_analyst import ReconAnalystAgent
from src.agents.exploit_researcher import ExploitResearcherAgent
from src.agents.strategist import StrategistAgent
from src.agents.reporter import ReporterAgent
from src.rag.context_builder import ContextBuilder
from src.rag.query_engine import RAGQueryEngine

class AEGISOrchestrator:
    """Main orchestrator for AEGIS-α"""
    
    def __init__(self, config_path: str = "config"):
        self.config_path = Path(config_path)
        self.load_config()
        
        self.state_manager = StateManager(Path("data/states"))
        self.tool_executor = ToolExecutor(self.config)
        self.rag_engine = RAGQueryEngine()
        self.context_builder = ContextBuilder(self.rag_engine)
        
        # Initialize agents
        self.agents = {
            'planner': PlannerAgent(self.config),
            'recon_analyst': ReconAnalystAgent(self.config),
            'exploit_researcher': ExploitResearcherAgent(self.config),
            'strategist': StrategistAgent(self.config),
            'reporter': ReporterAgent(self.config)
        }
        
        self.current_state = {}
        
    def load_config(self):
        """Load configuration from YAML files"""
        with open(self.config_path / "agents.yaml", 'r') as f:
            self.agent_config = yaml.safe_load(f)
        with open(self.config_path / "tools.yaml", 'r') as f:
            self.tool_config = yaml.safe_load(f)
        self.config = {
            'agents': self.agent_config,
            'tools': self.tool_config
        }
    
    async def run(self, targets: List[str], mode: str = "auto", 
                  human_approval: bool = True) -> Dict[str, Any]:
        """Main execution flow"""
        
        session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        logger.info(f"Starting AEGIS-α session {session_id} for targets: {targets}")
        
        # Initialize session state
        self.current_state = {
            'session_id': session_id,
            'targets': targets,
            'start_time': datetime.now().isoformat(),
            'mode': mode,
            'phases': {}
        }
        
        try:
            # Phase 1: Reconnaissance
            self.current_state['phases']['recon'] = await self._run_recon(targets)
            
            # Phase 2: Planning
            self.current_state['phases']['planning'] = await self._run_planning()
            
            # Phase 3: Tool Execution
            self.current_state['phases']['execution'] = await self._run_tools()
            
            # Phase 4: Analysis
            self.current_state['phases']['analysis'] = await self._run_analysis()
            
            # Phase 5: Strategy Generation
            self.current_state['phases']['strategy'] = await self._run_strategy()
            
            # Phase 6: Reporting
            self.current_state['phases']['report'] = await self._run_reporting()
            
            # Save final state
            self.state_manager.save_state(self.current_state)
            
            logger.success(f"Session {session_id} completed successfully")
            
        except Exception as e:
            logger.error(f"Session failed: {str(e)}")
            self.current_state['error'] = str(e)
            self.state_manager.save_state(self.current_state)
            
        return self.current_state
    
    async def _run_recon(self, targets: List[str]) -> Dict:
        """Run initial reconnaissance"""
        logger.info("Starting reconnaissance phase")
        
        recon_results = {
            'nmap': {},
            'services': [],
            'raw_outputs': {}
        }
        
        # Run Nmap discovery
        for target in targets:
            logger.debug(f"Scanning {target}")
            nmap_result = await self.tool_executor.run_nmap_discovery(target)
            recon_results['nmap'][target] = nmap_result
            recon_results['raw_outputs'][f'nmap_{target}'] = nmap_result['raw']
            
            # Parse services
            for host in nmap_result.get('hosts', []):
                for port in host.get('ports', []):
                    service = {
                        'host': host['address'],
                        'port': port['port'],
                        'protocol': port['protocol'],
                        'service': port.get('service', {}).get('name', 'unknown'),
                        'version': port.get('service', {}).get('version', ''),
                        'product': port.get('service', {}).get('product', ''),
                        'state': port.get('state', 'closed')
                    }
                    if service['state'] == 'open':
                        recon_results['services'].append(service)
        
        # Enhance with RAG context
        for service in recon_results['services']:
            context = await self.context_builder.get_service_context(service)
            service['context'] = context
        
        return recon_results
    
    async def _run_planning(self) -> Dict:
        """Run planning agent to determine next steps"""
        logger.info("Running planning agent")
        
        planner = self.agents['planner']
        
        # Build context for planner
        context = {
            'targets': self.current_state['targets'],
            'services': self.current_state['phases']['recon']['services'],
            'nmap_results': self.current_state['phases']['recon']['nmap']
        }
        
        # Get plan from agent
        plan = await planner.generate_plan(context)
        
        return plan
    
    async def _run_tools(self) -> Dict:
        """Execute tools according to plan"""
        logger.info("Executing planned tools")
        
        execution_results = {
            'nuclei': [],
            'searchsploit': [],
            'metasploit': []
        }
        
        plan = self.current_state['phases']['planning']
        
        # Run tools in parallel where safe
        tasks = []
        
        for tool_task in plan.get('steps', []):
            tool = tool_task.get('tool')
            args = tool_task.get('args')
            target = tool_task.get('target')
            
            if tool == 'nuclei':
                tasks.append(self.tool_executor.run_nuclei(target, args))
            elif tool == 'searchsploit':
                tasks.append(self.tool_executor.run_searchsploit(args))
            elif tool == 'metasploit':
                tasks.append(self.tool_executor.run_metasploit(target, args))
        
        # Execute concurrently
        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Organize results
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    logger.error(f"Tool execution failed: {result}")
                    continue
                    
                tool_name = plan['steps'][i]['tool']
                if tool_name in execution_results:
                    execution_results[tool_name].append(result)
        
        return execution_results
    
    async def _run_analysis(self) -> Dict:
        """Run recon analyst and exploit researcher"""
        logger.info("Running analysis phase")
        
        recon_analyst = self.agents['recon_analyst']
        exploit_researcher = self.agents['exploit_researcher']
        
        # Get recon analysis
        recon_analysis = await recon_analyst.analyze(
            self.current_state['phases']['recon']
        )
        
        # Get exploit research
        exploit_research = await exploit_researcher.research(
            self.current_state['phases']['recon'],
            self.current_state['phases']['execution']
        )
        
        return {
            'recon_analysis': recon_analysis,
            'exploit_research': exploit_research
        }
    
    async def _run_strategy(self) -> Dict:
        """Generate exploitation strategy"""
        logger.info("Generating exploitation strategy")
        
        strategist = self.agents['strategist']
        
        strategy = await strategist.generate_strategy(
            self.current_state['phases']['analysis']
        )
        
        return strategy
    
    async def _run_reporting(self) -> Dict:
        """Generate final report"""
        logger.info("Generating report")
        
        reporter = self.agents['reporter']
        
        report = await reporter.generate_report(self.current_state)
        
        # Save report to file
        report_path = Path(f"data/reports/report_{self.current_state['session_id']}.md")
        report_path.parent.mkdir(exist_ok=True)
        report_path.write_text(report['content'])
        
        return report