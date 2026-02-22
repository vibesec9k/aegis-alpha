# aegis.py
#!/usr/bin/env python3
"""
AEGIS-α: Autonomous Exploit Graph for Intelligent Security
Command-line interface
"""

import asyncio
import click
from pathlib import Path
import sys
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.prompt import Confirm

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from src.orchestrator.core import AEGISOrchestrator

console = Console()

@click.group()
def cli():
    """AEGIS-α - Autonomous Penetration Testing Tool"""
    pass

@cli.command()
@click.argument('targets', nargs=-1, required=True)
@click.option('--mode', '-m', type=click.Choice(['quick', 'full', 'stealth']), 
              default='quick', help='Scan mode')
@click.option('--no-approval', is_flag=True, help='Skip human approval (dangerous)')
@click.option('--output', '-o', type=click.Path(), help='Output directory')
@click.option('--config', '-c', type=click.Path(), default='config', help='Config directory')
def scan(targets, mode, no_approval, output, config):
    """Run AEGIS-α scan against targets"""
    
    console.print("[bold cyan]AEGIS-α Starting...[/bold cyan]")
    console.print(f"Targets: {', '.join(targets)}")
    console.print(f"Mode: {mode}")
    
    if not no_approval:
        console.print("[yellow]Human approval required for exploitation[/yellow]")
    
    # Run orchestrator
    async def run_scan():
        orchestrator = AEGISOrchestrator(config)
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            
            task = progress.add_task("Running reconnaissance...", total=None)
            
            result = await orchestrator.run(
                targets=list(targets),
                mode=mode,
                human_approval=not no_approval
            )
            
            progress.update(task, completed=True)
        
        # Display summary
        console.print("\n[bold green]Scan Complete![/bold green]")
        
        table = Table(title="Session Summary")
        table.add_column("Session ID", style="cyan")
        table.add_column("Targets", style="green")
        table.add_column("Services Found", style="yellow")
        table.add_column("Vulnerabilities", style="red")
        
        session_id = result.get('session_id', 'unknown')
        services = len(result.get('phases', {}).get('recon', {}).get('services', []))
        vulns = len(result.get('phases', {}).get('analysis', {}).get('exploit_research', []))
        
        table.add_row(
            session_id,
            ', '.join(targets),
            str(services),
            str(vulns)
        )
        
        console.print(table)
        console.print(f"\nReport saved to: data/reports/report_{session_id}.md")
    
    asyncio.run(run_scan())

@cli.command()
def update():
    """Update knowledge base"""
    console.print("[bold cyan]Updating Knowledge Base...[/bold cyan]")
    
    from scripts.update_kb import KnowledgeBaseUpdater
    
    async def run_update():
        updater = KnowledgeBaseUpdater()
        await updater.update_all()
    
    asyncio.run(run_update())
    console.print("[green]Knowledge base updated successfully[/green]")

@cli.command()
@click.argument('session_id')
def show(session_id):
    """Show session details"""
    from src.orchestrator.state_manager import StateManager
    
    state_manager = StateManager(Path("data/states"))
    state = state_manager.load_state(session_id)
    
    if not state:
        console.print(f"[red]Session {session_id} not found[/red]")
        return
    
    console.print(f"[bold]Session: {session_id}[/bold]")
    console.print(f"Start Time: {state.get('start_time')}")
    console.print(f"Targets: {', '.join(state.get('targets', []))}")
    console.print(f"Mode: {state.get('mode')}")
    
    # Show findings
    analysis = state.get('phases', {}).get('analysis', {})
    exploits = analysis.get('exploit_research', [])
    
    if exploits:
        table = Table(title="Exploit Findings")
        table.add_column("Service", style="cyan")
        table.add_column("CVE", style="yellow")
        table.add_column("Exploit", style="green")
        table.add_column("Risk", style="red")
        
        for exp in exploits:
            table.add_row(
                exp.get('service', 'unknown'),
                exp.get('cve', ''),
                exp.get('exploit_id', ''),
                exp.get('risk', 'unknown')
            )
        
        console.print(table)
    else:
        console.print("[yellow]No exploits found[/yellow]")

@cli.command()
@click.argument('session_id')
@click.argument('exploit_index', type=int)
def validate(session_id, exploit_index):
    """Validate a specific exploit in a safe environment"""
    console.print("[bold yellow]Validation mode - will not execute actual exploits[/bold yellow]")
    
    if not Confirm.ask("Continue with validation?"):
        return
    
    from scripts.validate import ExploitValidator
    
    validator = ExploitValidator()
    asyncio.run(validator.validate(session_id, exploit_index))

if __name__ == "__main__":
    cli()