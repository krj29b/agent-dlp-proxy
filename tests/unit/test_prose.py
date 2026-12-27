import time
import unittest

from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import (
    Policy,
    ProseNerConfig,
)
from agent_dlp.dlp.sse import restore_json


class ProseNerTests(unittest.TestCase):
    def test_prose_ner_masks_names_in_prose_but_skips_code(self):
        policy = Policy(prose_ner=ProseNerConfig(enabled=True, threshold=0.80))
        start = time.perf_counter()
        scanner = Scanner(policy)
        print(f"Prose NER load: {time.perf_counter() - start:.3f} s")
        content = (
            "Jan Kowalski z Warszawy pracuje w Polmex Sp. z o.o.\n"
            "Technologie: React, PostgreSQL.\n"
            "```python\nfrom collections import OrderedDict\nparts[::2] = words[375::375]\n```\n"
        )
        payload = {"messages": [{"role": "user", "content": content}]}
        masked, mapping = scanner.sanitize(payload)
        text = masked["messages"][0]["content"]
        for value in ("Jan", "Kowalski", "Warszawy", "Polmex"):
            self.assertNotIn(value, text)
            self.assertTrue(any(value in original for original in mapping.values()), value)
        for kept in ("React", "PostgreSQL", "OrderedDict", "parts[::2]"):
            self.assertIn(kept, text)
        self.assertEqual(restore_json(masked, mapping), payload)
