# src/orchestrator/tool_executor.py
import asyncio
import subprocess
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Any
import xml.etree.ElementTree as ET
from loguru import logger

class ToolExecutor:
    """Handles execution of security tools"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.tool_paths = self._discover_tools()
        
    def _discover_tools(self) -> Dict:
        """Discover installed tools in Kali"""
        paths = {}
        
        # Common Kali tool locations
        tool_locations = {
            'nmap': ['/usr/bin/nmap', '/usr/local/bin/nmap'],
            'masscan': ['/usr/bin/masscan', '/usr/local/bin/masscan'],
            'nuclei': ['/usr/bin/nuclei', '/usr/local/bin/nuclei', '~/.local/bin/nuclei'],
            'searchsploit': ['/usr/bin/searchsploit', '/opt/exploitdb/searchsploit'],
            'msfconsole': ['/usr/bin/msfconsole', '/usr/local/bin/msfconsole']
        }
        
        for tool, locations in tool_locations.items():
            for loc in locations:
                expanded = Path(loc).expanduser()
                if expanded.exists():
                    paths[tool] = str(expanded)
                    break
        
        return paths
    
    async def run_nmap_discovery(self, target: str, options: str = "-sV -sC -O --osscan-guess") -> Dict:
        """Run Nmap discovery scan"""
        logger.info(f"Running Nmap on {target}")
        
        cmd = [self.tool_paths.get('nmap', 'nmap'), options, "-oX", "-", target]
        
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            if process.returncode != 0:
                logger.error(f"Nmap failed: {stderr.decode()}")
                return {'error': stderr.decode(), 'raw': stdout.decode()}
            
            # Parse XML output
            return self._parse_nmap_xml(stdout.decode())
            
        except Exception as e:
            logger.error(f"Nmap execution error: {str(e)}")
            return {'error': str(e)}
    
    def _parse_nmap_xml(self, xml_data: str) -> Dict:
        """Parse Nmap XML output"""
        result = {'hosts': []}
        
        try:
            root = ET.fromstring(xml_data)
            
            for host in root.findall('host'):
                host_info = {'address': '', 'ports': []}
                
                # Get IP address
                address = host.find('address')
                if address is not None:
                    host_info['address'] = address.get('addr', '')
                
                # Get hostnames
                hostnames = host.find('hostnames')
                if hostnames is not None:
                    host_info['hostnames'] = [
                        h.get('name') for h in hostnames.findall('hostname')
                    ]
                
                # Get ports
                ports = host.find('ports')
                if ports is not None:
                    for port in ports.findall('port'):
                        port_info = {
                            'port': int(port.get('portid', 0)),
                            'protocol': port.get('protocol', ''),
                            'state': port.find('state').get('state', '') if port.find('state') is not None else 'unknown'
                        }
                        
                        service = port.find('service')
                        if service is not None:
                            port_info['service'] = {
                                'name': service.get('name', ''),
                                'product': service.get('product', ''),
                                'version': service.get('version', ''),
                                'extrainfo': service.get('extrainfo', '')
                            }
                        
                        host_info['ports'].append(port_info)
                
                result['hosts'].append(host_info)
                
        except ET.ParseError as e:
            logger.error(f"Failed to parse Nmap XML: {e}")
            
        return result
    
    async def run_nuclei(self, target: str, template: str = "-t http/cves/") -> Dict:
        """Run Nuclei vulnerability scanner"""
        logger.info(f"Running Nuclei on {target}")
        
        cmd = [
            self.tool_paths.get('nuclei', 'nuclei'),
            "-u", target,
            template,
            "-json"
        ]
        
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            findings = []
            for line in stdout.decode().split('\n'):
                if line.strip():
                    try:
                        findings.append(json.loads(line))
                    except:
                        pass
            
            return {
                'target': target,
                'findings': findings,
                'raw': stdout.decode()
            }
            
        except Exception as e:
            logger.error(f"Nuclei execution error: {str(e)}")
            return {'error': str(e)}
    
    async def run_searchsploit(self, query: str) -> Dict:
        """Run SearchSploit to find exploits"""
        logger.info(f"Running SearchSploit for: {query}")
        
        cmd = [
            self.tool_paths.get('searchsploit', 'searchsploit'),
            query,
            "--json"
        ]
        
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            try:
                result = json.loads(stdout.decode())
            except:
                result = {'results': []}
            
            return result
            
        except Exception as e:
            logger.error(f"SearchSploit execution error: {str(e)}")
            return {'error': str(e)}
    
    async def run_metasploit(self, target: str, module: str) -> Dict:
        """Run Metasploit module (simulated/with human approval)"""
        logger.warning(f"Metasploit execution requires human approval: {module} on {target}")
        
        # Return instructions for manual execution
        return {
            'target': target,
            'module': module,
            'command': f"msfconsole -q -x 'use {module}; set RHOSTS {target}; run'",
            'requires_human': True
        }