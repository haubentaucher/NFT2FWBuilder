import re

def model_to_regex(model):
    model = model.strip()
    if model == 'EMPTY':
        return ''
    if model == 'ANY':
        return r'(?:\w+ )*'
    toks = re.findall(r'[\w.:-]+|[()|?*+,]', model)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def suffix(s):
        q = ''
        while peek() in ('*', '?', '+'):
            q += take()
        return s + q

    def term():
        if peek() == '(':
            take()
            inner = seq()
            assert take() == ')'
            return suffix('(?:' + inner + ')')
        return suffix('(?:' + take() + ' )')

    def item():
        parts = [term()]
        while peek() == '|':
            take()
            parts.append(term())
        if len(parts) == 1:
            return parts[0]
        return '(?:' + '|'.join(parts) + ')'

    def seq():
        parts = [item()]
        while peek() == ',':
            take()
            parts.append(item())
        return ''.join(parts)

    return suffix(seq()) if False else seq()
