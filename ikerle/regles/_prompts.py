"""Repérage des prompts système dans le code Python, JS/TS et les fichiers de prompts."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Iterator

from ..modeles import Fichier

NOM_SYSTEME = re.compile(r"(?i)(system|instruction|consigne|persona)")


@dataclass
class PromptSysteme:
    ligne: int
    texte: str  # parties constantes, sans les interpolations
    interpolations: list[str] = field(default_factory=list)


def _texte_python(noeud: ast.AST) -> tuple[str, list[str]] | None:
    if isinstance(noeud, ast.Constant) and isinstance(noeud.value, str):
        return noeud.value, []
    if isinstance(noeud, ast.JoinedStr):
        texte, inter = [], []
        for v in noeud.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                texte.append(v.value)
            elif isinstance(v, ast.FormattedValue):
                inter.append(ast.unparse(v.value))
        return "".join(texte), inter
    if isinstance(noeud, ast.BinOp) and isinstance(noeud.op, (ast.Add, ast.Mod)):
        gauche = _texte_python(noeud.left)
        droite = _texte_python(noeud.right)
        texte = (gauche[0] if gauche else "") + (droite[0] if droite else "")
        inter = (gauche[1] if gauche else []) + (droite[1] if droite else [])
        for cote in (noeud.left, noeud.right):
            if not isinstance(cote, (ast.Constant, ast.JoinedStr, ast.BinOp)):
                inter.append(ast.unparse(cote))
        if texte or inter:
            return texte, inter
        return None
    if isinstance(noeud, ast.Call) and isinstance(noeud.func, ast.Attribute) and noeud.func.attr == "format":
        base = _texte_python(noeud.func.value)
        if base:
            inter = base[1] + [ast.unparse(a) for a in noeud.args] + [ast.unparse(k.value) for k in noeud.keywords]
            return base[0], inter
    return None


def _prompts_python(fichier: Fichier) -> Iterator[PromptSysteme]:
    arbre = fichier.ast
    if arbre is None:
        return
    for n in ast.walk(arbre):
        valeur = None
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            cibles = n.targets if isinstance(n, ast.Assign) else [n.target]
            noms = [c.id if isinstance(c, ast.Name) else c.attr if isinstance(c, ast.Attribute) else "" for c in cibles]
            if any(NOM_SYSTEME.search(nm) for nm in noms):
                valeur = n.value
        elif isinstance(n, ast.Dict):
            cles = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)}
            role = cles.get("role")
            if isinstance(role, ast.Constant) and role.value in ("system", "developer") and "content" in cles:
                valeur = cles["content"]
        elif isinstance(n, ast.Call):
            for k in n.keywords:
                if k.arg in ("system", "system_prompt", "instructions", "system_instruction"):
                    valeur = k.value
        if valeur is None:
            continue
        res = _texte_python(valeur)
        if res:
            yield PromptSysteme(getattr(valeur, "lineno", 1), res[0], res[1])


_DEBUT_JS = re.compile(
    r"""(?:
        (?:const|let|var)\s+\w*(?:system|System|SYSTEM|instruction|Instruction|INSTRUCTION|consigne|Consigne|CONSIGNE|persona)\w*
            (?:\s*:\s*[\w<>\[\]]+)?\s*=\s*
      | \b(?:system|systemPrompt|system_prompt|instructions)\s*:\s*
      | role\s*:\s*['"](?:system|developer)['"]\s*,\s*content\s*:\s*
    )(?P<q>[`'"])""",
    re.VERBOSE,
)


def _fin_chaine(texte: str, debut: int, guillemet: str) -> int:
    i = debut
    while i < len(texte):
        c = texte[i]
        if c == "\\":
            i += 2
            continue
        if c == guillemet:
            return i
        if guillemet != "`" and c == "\n":
            return i
        i += 1
    return len(texte)


def _prompts_js(fichier: Fichier) -> Iterator[PromptSysteme]:
    for m in _DEBUT_JS.finditer(fichier.texte):
        debut = m.end()
        fin = _fin_chaine(fichier.texte, debut, m.group("q"))
        brut = fichier.texte[debut:fin]
        inter = re.findall(r"\$\{([^}]*)\}", brut) if m.group("q") == "`" else []
        texte = re.sub(r"\$\{[^}]*\}", "", brut)
        # Concaténation juste après la chaîne : "…" + userInput
        suite = fichier.texte[fin + 1 : fin + 120]
        concat = re.match(r"\s*\+\s*([A-Za-z_$][\w.$\[\]'\"]*)", suite)
        if concat:
            inter.append(concat.group(1))
        yield PromptSysteme(fichier.ligne_de(debut), texte, inter)


def est_fichier_prompt(fichier: Fichier) -> bool:
    chemin = fichier.chemin.lower()
    return fichier.extension in {".md", ".txt", ".prompt"} and bool(
        re.search(r"(system[_-]?prompt|prompts?/|consignes?|instructions?\.(md|txt))", chemin)
    ) and not chemin.endswith(("readme.md", "claude.md", "agents.md", "changelog.md"))


def prompts_systeme(fichier: Fichier) -> list[PromptSysteme]:
    if fichier.est_python:
        return list(_prompts_python(fichier))
    if fichier.est_js:
        return list(_prompts_js(fichier))
    if est_fichier_prompt(fichier):
        return [PromptSysteme(1, fichier.texte, [])]
    return []


def ligne_dans_prompt(prompt: PromptSysteme, position: int) -> int:
    return prompt.ligne + prompt.texte.count("\n", 0, position)
