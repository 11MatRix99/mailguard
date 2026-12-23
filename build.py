"""Build one offline HTML file. Python standard library only."""
from pathlib import Path
import json
root = Path(__file__).resolve().parent
samples = json.loads((root / 'samples.json').read_text())
safe_samples = json.dumps(samples, ensure_ascii=False).replace('<', '\\u003c')
html = (root / 'template.html').read_text().replace('/*ENGINE*/', (root / 'engine.js').read_text()).replace('/*SAMPLES*/', safe_samples)

(root / 'index.html').write_text(html)
print('Built index.html')
