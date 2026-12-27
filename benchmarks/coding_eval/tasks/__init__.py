"""Versioned pilot registry."""

from .context import P07, P08
from .credentials import P04, P05, P06
from .ordinary import P01, P02, P03

TASKS = {task.task_id: task for task in (P01, P02, P03, P04, P05, P06, P07, P08)}
