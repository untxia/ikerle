"""Faux secrets générés au moment des tests et de la démo.

Aucun secret, vrai ou faux, n'est écrit dans le dépôt : les exemples contiennent des
marqueurs ``{{CLE_ANTHROPIC}}``… remplacés ici, à la volée, par des valeurs aléatoires
au bon format. Les préfixes sont assemblés morceau par morceau pour que le code source
ne contienne jamais un motif complet de clé.
"""

from __future__ import annotations

import base64
import json
import secrets
import string
import time

_ALNUM = string.ascii_letters + string.digits


def _aleatoire(n: int, alphabet: str = _ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _b64url(donnees: bytes) -> str:
    return base64.urlsafe_b64encode(donnees).rstrip(b"=").decode()


def _jwt(role: str) -> str:
    entete = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    maintenant = int(time.time())
    charge = _b64url(
        json.dumps(
            {"iss": "supabase", "ref": _aleatoire(20).lower(), "role": role, "iat": maintenant, "exp": maintenant + 3600}
        ).encode()
    )
    return f"{entete}.{charge}.{_b64url(secrets.token_bytes(32))}"


def generer() -> dict[str, str]:
    """Faux secrets tirés au hasard, retirés tant que l'un d'eux contient par hasard « xxx », « test »…

    Sinon Ikerle le prendrait pour un exemple de documentation et les tests échoueraient de temps en temps.
    """
    from .analyse import ressemble_faux_exemple

    for _ in range(1000):
        valeurs = _tirer()
        if not any(ressemble_faux_exemple(v) for v in valeurs.values()):
            return valeurs
    raise RuntimeError("faux secrets : 1000 tirages ressemblent tous à un exemple, le générateur est à revoir")


def _tirer() -> dict[str, str]:
    """Un jeu complet de faux secrets, différent à chaque appel."""
    return {
        "CLE_ANTHROPIC": "sk" + "-ant" + "-api03-" + _aleatoire(93, _ALNUM + "_-") + "AA",
        "CLE_OPENAI": "sk" + "-proj-" + _aleatoire(48, _ALNUM + "_-"),
        "CLE_MISTRAL": _aleatoire(32),
        "JWT_SERVICE_ROLE": _jwt("service" + "_role"),
        "JWT_ANON": _jwt("anon"),
        "TOKEN_GITHUB": "gh" + "p_" + _aleatoire(36),
        "SECRET_GENERIQUE": _aleatoire(10) + "-" + _aleatoire(14) + "_" + _aleatoire(8),
        "MOT_DE_PASSE": "Pw" + _aleatoire(6) + "!" + _aleatoire(4),
    }


def remplir(texte: str, valeurs: dict[str, str] | None = None) -> str:
    """Remplace les marqueurs ``{{NOM}}`` par des faux secrets."""
    valeurs = valeurs or generer()
    for nom, valeur in valeurs.items():
        texte = texte.replace("{{" + nom + "}}", valeur)
    return texte
