"""WordPress context layer: entrypoint extraction, guards, and finding linking."""

from agent.wordpress.entrypoint_extractor import Entrypoint, EntrypointExtractor
from agent.wordpress.linker import link_findings
from agent.wordpress.php_index import FunctionDef, PhpSourceIndex
from agent.wordpress.security_model import GuardAnalysis, analyze_body

__all__ = [
    "Entrypoint",
    "EntrypointExtractor",
    "link_findings",
    "FunctionDef",
    "PhpSourceIndex",
    "GuardAnalysis",
    "analyze_body",
]
