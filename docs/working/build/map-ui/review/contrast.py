"""WCAG 2.x contrast of the map-ui theme tokens (review). Local computation only."""
def lin(c):
    c = c / 255; return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
def L(h):
    h = h.lstrip('#'); r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4)); return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
def cr(a, b):
    la, lb = sorted((L(a), L(b)), reverse=True); return (la + 0.05) / (lb + 0.05)
rows = [('light', '#fcfcfb', k, v) for k, v in dict(muted='#898781', identity='#e87ba4', high='#ec835a', medium='#fab219', hop1_old='#104281', hop3_old='#86b6ef', hop3_new='#5b93dc', ink3='#6f6d68').items()]
rows += [('dark', '#1a1a19', k, v) for k, v in dict(hop1_old='#104281', hop2_old='#2a78d6', hop1_new='#c6dcf8', hop2_new='#86b6ef', hop3_new='#3987e5', data='#008300', ink3='#a8a69d').items()]
for mode, bg, k, v in rows: print(f"{mode:5} {k:9} {v} vs {bg}: {cr(v, bg):.2f}:1")
