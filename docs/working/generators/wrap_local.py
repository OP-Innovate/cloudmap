"""Write a standalone (doctype + head) copy of the plan page into the project's docs folder."""
import sys
src, dest = sys.argv[1], sys.argv[2]
s = open(src, encoding='utf-8').read()
cut = s.index('</style>') + len('</style>')
head_part, body_part = s[:cut], s[cut:]
doc = ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
       '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">\n'
       '<style>:root{color-scheme:light;padding-top:env(safe-area-inset-top);padding-bottom:env(safe-area-inset-bottom)}'
       'body{margin:0;font:14px system-ui,-apple-system,"Segoe UI",sans-serif}img{max-width:100%}[hidden]{display:none!important}</style>\n'
       + head_part + '\n</head>\n<body>\n' + body_part + '\n</body>\n</html>\n')
open(dest, 'w', encoding='utf-8').write(doc)
print('wrote', dest, len(doc), 'bytes')
