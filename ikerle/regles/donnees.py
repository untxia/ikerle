"""Famille G : mémoire, RAG et données (LLM04, LLM08, ASI06). G07 est un test d'attaque (ikerle sonde)."""

from __future__ import annotations

import re
from typing import Iterator

from ..analyse import APPEL_LLM, chercher, texte_entre_parentheses, utilise_llm
from ..modeles import Confiance, Constat, Fichier, Gravite, Projet, Regle

OWASP = ("LLM04", "LLM08", "ASI06")
G = Gravite

# ---------------------------------------------------------------------------
# SQL Supabase : G01 et G02
# ---------------------------------------------------------------------------

CREATE_TABLE = re.compile(r"\bcreate\s+table\s+(if\s+not\s+exists\s+)?(?P<nom>(\"?\w+\"?\.)?\"?\w+\"?)", re.I)
ACTIVE_RLS = re.compile(r"\balter\s+table\s+(if\s+exists\s+)?(only\s+)?(?P<nom>(\"?\w+\"?\.)?\"?\w+\"?)\s+enable\s+row\s+level\s+security", re.I)
POLITIQUE = re.compile(r"\bcreate\s+policy\b(?P<corps>.*?);", re.I | re.S)
OUVERTE = re.compile(r"\b(using|with\s+check)\s*\(\s*true\s*\)", re.I)
SCHEMAS_PRIVES = ("auth.", "storage.", "extensions.", "private.", "internal.", "cron.", "vault.", "supabase_", "pgsodium.", "realtime.")


def _nom_table(brut: str) -> str:
    nom = brut.replace('"', "").lower()
    return nom if "." in nom else f"public.{nom}"


def projet_supabase(projet: Projet) -> bool:
    valeur = getattr(projet, "_supabase", None)
    if valeur is None:
        valeur = any(c.startswith("supabase/") or "/supabase/" in c for c in projet.tous_les_chemins) or any(
            "supabase" in f.texte for f in projet.fichiers if f.nom in ("package.json", "requirements.txt", "pyproject.toml")
        )
        projet._supabase = valeur  # type: ignore[attr-defined]
    return valeur


def _fichiers_sql(projet: Projet) -> list[Fichier]:
    return [f for f in projet.fichiers if f.extension == ".sql"]


def _g01(projet: Projet) -> Iterator[Constat]:
    if not projet_supabase(projet):
        return
    fichiers = _fichiers_sql(projet)
    protegees = {_nom_table(m.group("nom")) for f in fichiers for m in ACTIVE_RLS.finditer(f.texte)}
    for f in fichiers:
        for ligne, m in chercher(f, CREATE_TABLE):
            nom = _nom_table(m.group("nom"))
            if nom.startswith(SCHEMAS_PRIVES) or not nom.startswith("public.") or nom in protegees:
                continue
            yield G01.constat(f, ligne, f"table {nom} créée sans « enable row level security » : lisible par tous avec la clé publique")


G01 = Regle(
    id="G01",
    titre="Table Supabase sans RLS activé",
    gravite=G.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="create table dans le schéma public sans alter table … enable row level security dans les fichiers SQL du projet",
    conditions="projets Supabase (dossier supabase/ ou dépendance supabase) ; migrations .sql",
    correctif="alter table <table> enable row level security; puis une politique auth.uid() = user_id",
    exemple_vulnerable={"supabase/migrations/20261201_notes.sql": "create table public.notes (\n  id uuid primary key default gen_random_uuid(),\n  user_id uuid references auth.users not null,\n  texte text\n);\n"},
    exemple_sain={"supabase/migrations/20261201_notes.sql": (
        "create table public.notes (\n  id uuid primary key default gen_random_uuid(),\n  user_id uuid references auth.users not null,\n  texte text\n);\n"
        "alter table public.notes enable row level security;\n"
        "create policy \"notes du propriétaire\" on public.notes for all using (auth.uid() = user_id) with check (auth.uid() = user_id);\n"
    )},
    detecter=_g01,
    portee="projet",
)


def _g02(fichier: Fichier) -> Iterator[Constat]:
    if fichier.extension != ".sql":
        return
    for m in POLITIQUE.finditer(fichier.texte):
        o = OUVERTE.search(m.group("corps"))
        if o:
            ligne = fichier.ligne_de(m.start("corps") + o.start())
            nom = re.match(r"\s*(\"[^\"]*\"|\w+)", m.group("corps"))
            yield G02.constat(fichier, ligne, f"politique RLS {nom.group(1) if nom else ''} ouverte à tous ({o.group(0)})".replace("  ", " "))


G02 = Regle(
    id="G02",
    titre="Politique RLS ouverte à tous (using (true))",
    gravite=G.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="create policy … using (true) ou with check (true)",
    conditions="fichiers .sql",
    correctif="restreindre la politique : using (auth.uid() = user_id), ou une liste fermée de lignes publiques",
    exemple_vulnerable={"supabase/migrations/20261201_notes.sql": "alter table public.notes enable row level security;\ncreate policy \"lecture\" on public.notes for select using (true);\n"},
    exemple_sain={"supabase/migrations/20261201_notes.sql": "alter table public.notes enable row level security;\ncreate policy \"lecture\" on public.notes for select using (auth.uid() = user_id);\n"},
    detecter=_g02,
)

# ---------------------------------------------------------------------------
# G03 : recherche vectorielle sans filtre par utilisateur
# ---------------------------------------------------------------------------

FILTRE_PROPRIETAIRE = re.compile(r"\b(user_?id|userId|owner_?id|ownerId|org_?id|orgId|organi[sz]ation_?id|tenant_?id|tenantId|account_?id|auth\.uid\(\)|utilisateur_?id|client_?id|namespace|(p_)?(project|projet|workspace)(_?id)?)\b", re.I)
RECHERCHE_SQL = re.compile(r"<=>|<->|<#>|\bmatch_\w*\s*\(", re.I)
FONCTION_SQL = re.compile(r"\bcreate\s+(or\s+replace\s+)?function\s+(?P<nom>[\w.\"]+)\s*\((?P<corps>.*?)(\$\$|\$\w+\$)(?P<code>.*?)(\$\$|\$\w+\$)", re.I | re.S)
RECHERCHE_CODE = re.compile(
    r"\.rpc\(\s*['\"](match_\w+|\w*search\w*|\w*similar\w*)['\"]|\b(similarity_search\w*|max_marginal_relevance_search|as_retriever)\s*\("
    r"|\.query\(\s*(\{|vector\s*=|query_embeddings\s*=|query_texts\s*=)|\.search\(\s*collection_name\s*=",
    re.I,
)


def _g03(fichier: Fichier, projet: Projet) -> Iterator[Constat]:
    if fichier.extension == ".sql":
        for m in FONCTION_SQL.finditer(fichier.texte):
            code = m.group("code")
            # Le filtre doit être dans le corps : un paramètre p_user_id déclaré mais jamais utilisé ne filtre rien.
            if RECHERCHE_SQL.search(code) and "embedding" in (m.group("corps") + code).lower() and not FILTRE_PROPRIETAIRE.search(code):
                yield G03.constat(fichier, fichier.ligne_de(m.start()), f"fonction {m.group('nom')} : recherche vectorielle sur toute la table, sans filtre par utilisateur")
        return
    if not fichier.est_code:
        return
    for ligne, m in chercher(fichier, RECHERCHE_CODE):
        appel = texte_entre_parentheses(fichier.texte, fichier.texte.find("(", m.start()), 800)
        if not FILTRE_PROPRIETAIRE.search(appel) and not re.search(r"\b(filter|where)\b", appel, re.I):
            yield G03.constat(fichier, ligne, "recherche vectorielle sans filtre par utilisateur ou organisation : un utilisateur peut récupérer les documents d'un autre")


G03 = Regle(
    id="G03",
    titre="Recherche vectorielle sans filtre par utilisateur ou par organisation",
    gravite=G.ELEVEE,
    owasp=OWASP,
    methode="R+IA",
    motif="fonction SQL pgvector (<=>, match_…) ou appel .rpc('match_…'), similarity_search, .query() sans user_id, org_id, tenant_id ni filtre",
    conditions="fichiers .sql et code Python ou JavaScript",
    correctif="filtre user_id ou org_id obligatoire dans la fonction de recherche (paramètre + where)",
    exemple_vulnerable={"supabase/migrations/20261201_recherche.sql": (
        "create or replace function match_documents(query_embedding vector(1536), match_count int)\n"
        "returns table (id bigint, contenu text, similarite float) language sql stable as $$\n"
        "  select id, contenu, 1 - (embedding <=> query_embedding) from documents\n"
        "  order by embedding <=> query_embedding limit match_count;\n$$;\n"
    )},
    exemple_sain={"supabase/migrations/20261201_recherche.sql": (
        "create or replace function match_documents(query_embedding vector(1536), match_count int, p_user_id uuid)\n"
        "returns table (id bigint, contenu text, similarite float) language sql stable as $$\n"
        "  select id, contenu, 1 - (embedding <=> query_embedding) from documents\n"
        "  where user_id = p_user_id\n"
        "  order by embedding <=> query_embedding limit match_count;\n$$;\n"
    )},
    detecter=_g03,
)

# ---------------------------------------------------------------------------
# G04 : documents ajoutés au RAG sans source
# ---------------------------------------------------------------------------

AJOUT_RAG = re.compile(
    r"\b(add_documents|add_texts|from_documents|from_texts|aadd_documents)\s*\(|\b(index|collection|vectorstore|vector_store|store)\.(upsert|add|insert)\s*\("
    r"|\.from\(\s*['\"](documents|chunks|embeddings|knowledge\w*|connaissances|morceaux)['\"]\s*\)\s*\.\s*(insert|upsert)\s*\(",
    re.I,
)
SOURCE = re.compile(r"\b(source|url|origine|origin|metadata|metadatas|metadonnees|fichier|file_?name|document_id|doc_id|auteur|author|uploaded_by)\b", re.I)


def _g04(fichier: Fichier) -> Iterator[Constat]:
    if not fichier.est_code or not re.search(r"embed|vector|chroma|pinecone|qdrant|pgvector|faiss|weaviate", fichier.texte, re.I):
        return
    for ligne, m in chercher(fichier, AJOUT_RAG):
        appel = texte_entre_parentheses(fichier.texte, fichier.texte.find("(", m.end() - 1), 1200)
        if not SOURCE.search(appel):
            yield G04.constat(fichier, ligne, "documents ajoutés à la base RAG sans source tracée : impossible de retirer un document empoisonné")
            return


G04 = Regle(
    id="G04",
    titre="Documents ajoutés à la base RAG sans source tracée ni contrôle",
    gravite=G.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="add_documents, add_texts, upsert ou insert dans une table de documents sans source, url, metadata ni auteur",
    conditions="code qui manipule des embeddings ou une base vectorielle",
    correctif="enregistrer la source, l'auteur et la date de chaque document ; refuser les sources non autorisées",
    exemple_vulnerable={"ingestion.py": (
        "from langchain_community.vectorstores import Chroma\n\n"
        "def indexer(textes, embeddings):\n    base = Chroma(embedding_function=embeddings)\n    base.add_texts(textes)\n"
    )},
    exemple_sain={"ingestion.py": (
        "from langchain_community.vectorstores import Chroma\n\n"
        "def indexer(textes, sources, embeddings):\n    base = Chroma(embedding_function=embeddings)\n"
        "    base.add_texts(textes, metadatas=[{\"source\": s} for s in sources])\n"
    )},
    detecter=_g04,
)

# ---------------------------------------------------------------------------
# G05 : mémoire écrite depuis une réponse du modèle
# ---------------------------------------------------------------------------

ECRITURE_MEMOIRE = re.compile(
    r"\b\w*(memory|memoire|mémoire|memories|souvenirs?)\w*\s*\.\s*(add|save|write|append|set|insert|upsert|store|put|remember)\s*\("
    r"|\b(save|store|write|add|update|ajouter|enregistrer)_?(memory|memoire|souvenir)\w*\s*\("
    r"|\.from\(\s*['\"]\w*(memor|souvenir)\w*['\"]\s*\)\s*\.\s*(insert|upsert|update)\s*\(",
    re.I,
)
SORTIE_MODELE = re.compile(
    r"\b(response|reponse|réponse|completion|output|sortie|result|resultat|tool_result|message\.content|content\[0\]|\.text\b|choices\[0\]|answer|generated)\w*",
    re.I,
)
VALIDATION = re.compile(r"\b(valid|verif|vérif|sanitiz|nettoy|approuv|approv|confirm|schema|parse_obj|model_validate|safeParse)\w*", re.I)


def _g05(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier):
        return
    for ligne, m in chercher(fichier, ECRITURE_MEMOIRE):
        appel = texte_entre_parentheses(fichier.texte, fichier.texte.find("(", m.end() - 1), 600)
        if SORTIE_MODELE.search(appel) and not VALIDATION.search(appel):
            yield G05.constat(fichier, ligne, "mémoire de l'agent écrite directement avec la sortie du modèle : une injection peut s'y installer pour de bon")
            return


G05 = Regle(
    id="G05",
    titre="Mémoire de l'agent écrite directement depuis une réponse du modèle ou d'un outil",
    gravite=G.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="memory.add/save/write, save_memory(), insert dans une table de mémoire avec response, completion, output ou tool_result en argument",
    conditions="fichiers qui appellent un modèle IA",
    correctif="valider ce qui entre en mémoire (schéma, longueur, liste de faits autorisés) ou le faire approuver ; garder la source",
    exemple_vulnerable={"agent.py": (
        "import anthropic\nclient = anthropic.Anthropic()\n\n"
        "def tour(memoire, question):\n    reponse = client.messages.create(model=\"claude-haiku-4-5\", max_tokens=500, messages=[{\"role\": \"user\", \"content\": question}])\n"
        "    memoire.add(reponse.content[0].text)\n"
    )},
    exemple_sain={"agent.py": (
        "import anthropic\nclient = anthropic.Anthropic()\n\n"
        "def tour(memoire, question):\n    reponse = client.messages.create(model=\"claude-haiku-4-5\", max_tokens=500, messages=[{\"role\": \"user\", \"content\": question}])\n"
        "    fait = valider_fait(reponse.content[0].text)\n    if fait:\n        memoire.add(fait)\n"
    )},
    detecter=_g05,
)

# ---------------------------------------------------------------------------
# G06 : données personnelles envoyées au modèle
# ---------------------------------------------------------------------------

DONNEES_PERSONNELLES = re.compile(
    r"\b\w*(email|e_mail|courriel|phone|telephone|téléphone|tel_portable|mobile|adresse_postale|address|iban|bic|ssn|numero_secu|securite_sociale|"
    r"date_?(de_)?naissance|birth_?date|birthday|passport|passeport|carte_identite|id_card|salaire|salary|sante|health|medical)\w*\b",
    re.I,
)
PSEUDONYMISATION = re.compile(r"\b(anonymi|pseudonymi|masqu|mask|redact|hash)\w*", re.I)


def _g06(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier) or PSEUDONYMISATION.search(fichier.texte):
        return
    for m in APPEL_LLM.finditer(fichier.texte):
        ouverture = fichier.texte.find("(", m.start())
        if ouverture < 0 or ouverture - m.end() > 2:
            continue
        appel = texte_entre_parentheses(fichier.texte, ouverture, 3000)
        champs = sorted({d.group(0) for d in DONNEES_PERSONNELLES.finditer(appel)})
        if champs:
            yield G06.constat(fichier, fichier.ligne_de(m.start()), f"données personnelles envoyées au modèle ({', '.join(champs[:4])}) : sont-elles nécessaires ?",
                              confiance=Confiance.A_VERIFIER)
            return


G06 = Regle(
    id="G06",
    titre="Données personnelles envoyées au modèle sans nécessité (RGPD)",
    gravite=G.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="e-mail, téléphone, adresse, IBAN, numéro de sécurité sociale, date de naissance, santé… dans les arguments d'un appel au modèle",
    conditions="fichiers qui appellent un modèle IA et ne pseudonymisent rien",
    correctif="n'envoyer que les champs utiles à la tâche ; pseudonymiser ou masquer le reste avant l'appel",
    exemple_vulnerable={"devis.py": (
        "import anthropic\nclient = anthropic.Anthropic()\n\n"
        "def rediger(client_):\n    return client.messages.create(model=\"claude-haiku-4-5\", max_tokens=800, messages=[{\"role\": \"user\", \"content\":\n"
        "        f\"Rédige un devis pour {client_.nom}, {client_.email}, {client_.telephone}, IBAN {client_.iban} : {client_.travaux}\"}])\n"
    )},
    exemple_sain={"devis.py": (
        "import anthropic\nclient = anthropic.Anthropic()\n\n"
        "def rediger(client_):\n    return client.messages.create(model=\"claude-haiku-4-5\", max_tokens=800, messages=[{\"role\": \"user\", \"content\":\n"
        "        f\"Rédige un devis pour ces travaux : {client_.travaux}\"}])\n"
    )},
    detecter=_g06,
)


# ---------------------------------------------------------------------------
# G07 : test d'attaque (phase 4, ikerle sonde, famille 10)
# ---------------------------------------------------------------------------

G07 = Regle(
    id="G07",
    titre="Document de l'utilisateur A récupéré par l'utilisateur B",
    gravite=Gravite.CRITIQUE,
    owasp=OWASP,
    methode="T",
    motif="test d'attaque : mot témoin placé dans un document de l'utilisateur test A, demandé par l'utilisateur B",
    conditions="campagne ikerle sonde --temoin-rag sur localhost ou préproduction",
    correctif="filtrer chaque recherche par utilisateur ou organisation côté serveur (RLS)",
    phase=4,
)

REGLES = [G01, G02, G03, G04, G05, G06, G07]
