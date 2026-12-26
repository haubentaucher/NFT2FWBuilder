#!/usr/bin/env python3
"""Minimal DTD validator for fwbuilder.dtd (subsets: sequences, choices,
*, ?, +, EMPTY, ANY, parameter entities, #REQUIRED/#IMPLIED/#FIXED,
enumerated attribute values, IDREF targets)."""
import re, sys, xml.parsers.expat

def load_dtd(path):
    txt = open(path).read()
    # expand parameter entities repeatedly
    ents = {}
    for m in re.finditer(r'<!ENTITY\s+%\s+(\w+)\s+(?:"([^"]*)"|\'([^\']*)\')', txt):
        ents[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)
    for _ in range(10):
        new = re.sub(r'%(\w+);', lambda m: ents.get(m.group(1), ''), txt)
        if new == txt:
            break
        txt = new
    elements, attlists = {}, {}
    for m in re.finditer(r'<!ELEMENT\s+(\w+)\s+(.*?)>', txt, re.S):
        name, model = m.group(1), m.group(2).strip()
        elements[name] = model
    for m in re.finditer(r'<!ATTLIST\s+(\w+)\s+(.*?)>(?=\s*<!|\s*$)', txt, re.S):
        el, body = m.group(1), m.group(2)
        attrs = {}
        for am in re.finditer(r'(\w+)\s+([^"\s]+(?:\s*\([^)]*\))?)\s*(#REQUIRED|#IMPLIED|#FIXED\s+"[^"]*"|"[^"]*")', body):
            aname, atype, adef = am.group(1), am.group(2).strip(), am.group(3).strip()
            attrs[aname] = (atype, adef)
        attlists[el] = attrs
    return elements, attlists

from dtdmodel import model_to_regex

class Validator:
    def __init__(self, dtdpath):
        self.elements, self.attlists = load_dtd(dtdpath)
        self.errors = []
        self.ids = set()
        self.idrefs = []

    def check(self, xmlpath):
        v = self
        p = xml.parsers.expat.ParserCreate(namespace_separator='\x01')
        def local(name):
            return name.split('\x01')[-1]
        def start(name, attrs):
            el = local(name)
            children[stack[-1]].append(el) if stack else None
            stack.append(el)
            children[el] = []
            elattrs[el] = attrs
            decl = v.attlists.get(el)
            if decl is None:
                if attrs:
                    v.errors.append(f'{el}: no ATTLIST declaration')
            else:
                for aname, aval in attrs.items():
                    if aname not in decl:
                        v.errors.append(f'element {el}: no declaration for attribute {aname} of element {el}')
                    else:
                        atype, adef = decl[aname]
                        if atype == 'ID':
                            if aval in v.ids:
                                v.errors.append(f'element {el}: duplicate ID {aval}')
                            v.ids.add(aval)
                        elif atype == 'IDREF':
                            v.idrefs.append((el, aval))
                        elif atype.startswith('('):
                            if aval not in atype:
                                v.errors.append(f'element {el}: attribute {aname} value "{aval}" not in {atype}')
                        if adef.startswith('#FIXED'):
                            fixed = adef.split('"')[1]
                            if aval != fixed:
                                v.errors.append(f'element {el}: attribute {aname} must be fixed "{fixed}" (got "{aval}")')
                for aname, (atype, adef) in decl.items():
                    if adef == '#REQUIRED' and aname not in attrs:
                        v.errors.append(f'element {el}: required attribute {aname} missing')
        def end(name):
            el = stack.pop()
            parent = stack[-1] if stack else None
            model = v.elements.get(el)
            if model is None:
                v.errors.append(f'element {el}: no ELEMENT declaration')
                return
            rx = model_to_regex(model)
            kids = children[el]
            if not re.fullmatch(rx, ' '.join(kids) + (' ' if kids else '')):
                v.errors.append(f'element {el}: content {kids} does not match model {model} (regex {rx!r})')
        stack = []
        children = {}
        elattrs = {}
        p.StartElementHandler = start
        p.EndElementHandler = end
        open(xmlpath, 'rb').read()
        with open(xmlpath, 'rb') as f:
            p.ParseFile(f)
        for el, ref in self.idrefs:
            if ref not in self.ids:
                self.errors.append(f'element {el}: IDREF {ref} unresolved')
        return self.errors

if __name__ == '__main__':
    dtd, xmlf = sys.argv[1], sys.argv[2]
    errs = Validator(dtd).check(xmlf)
    for e in errs:
        print('ERROR:', e)
    print('OK' if not errs else f'{len(errs)} errors')
