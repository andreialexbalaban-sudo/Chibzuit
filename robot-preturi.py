#!/usr/bin/env python3
"""Robotul de prețuri al Chibzuit.

Ia din Monitorul Prețurilor (monitorulpreturilor.info, Consiliul Concurenței) prețurile de azi pentru
produsele din harta-monitor.json și le scrie în preturi-zilnice.json, pe care aplicația îl citește peste date.json.
Pornește din .github/workflows/preturi-zilnice.yml (o dată pe zi). Nu are nevoie de parole sau chei.

Reguli de siguranță (un preț greșit ar ajunge la toată lumea):
- se iau doar prețurile fără promoție; la fiecare produs, cel mai des întâlnit (la egalitate, cel mai mic);
- un preț care diferă cu peste 30% de cel din date.json nu se ia: rămâne cel vechi și apare în raport;
- un produs care lipsește azi își păstrează ultimul preț cel mult 14 zile;
- dacă prețul sau gramajul din date.json au fost schimbate de mână, robotul nu mai atinge acea căsuță;
- dacă vin prea puține prețuri (Monitor căzut), nu se scrie nimic și rularea apare cu X roșu.
Se cer doar produsele din hartă (câteva cereri pe zi), cu pauză între ele.
"""
import json, os, re, socket, ssl, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import date, datetime
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.environ.get("MONITOR_URL", "https://monitorulpreturilor.info/pmonsvc/Retail")
PAUSE = float(os.environ.get("PAUZA", "2"))  # secunde între cereri
TODAY = os.environ.get("AZI") or datetime.now(ZoneInfo("Europe/Bucharest")).date().isoformat()
AGENT = "Chibzuit/1.0 (+https://github.com/%s)" % os.environ.get("GITHUB_REPOSITORY", "andreialexbalaban-sudo/Chibzuit")
NETWORKS = {"lidl": "4055329000008", "kaufland": "KAUFLAND", "carrefour": "5940475006709",
            "penny": "PENNY", "mega": "5940475870003"}
NAMES = {"lidl": "Lidl", "kaufland": "Kaufland", "carrefour": "Carrefour", "penny": "Penny", "mega": "Mega Image"}
CHUNK = 100       # produse pe o cerere
KEEP_DAYS = 14    # cât rămâne ultimul preț al unui produs care lipsește
MAX_JUMP = 0.30   # față de prețul din date.json
SAME = 0.021      # 1-2 bani (rotunjiri) nu înseamnă preț schimbat
MIN_FOUND = 0.5   # sub jumătate din prețuri găsite: nu scriem nimic
CTX = ssl.create_default_context()  # verificarea certificatului rămâne PORNITĂ
PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\n?", re.S)
REF = re.compile(rb"&#(x[0-9a-fA-F]+|[0-9]+);")


# ---------- certificatul Monitorului ----------

def openssl(args, data=b""):
    return subprocess.run(["openssl"] + args, input=data, capture_output=True, timeout=30)


def certs_in(raw):  # certificatele dintr-un răspuns PEM, DER sau PKCS7
    out = raw.decode("latin-1")
    if "BEGIN CERTIFICATE" not in out:
        for cmd in (["x509", "-inform", "DER"], ["pkcs7", "-inform", "DER", "-print_certs"]):
            r = openssl(cmd, raw)
            if r.returncode == 0:
                out = r.stdout.decode("latin-1")
                break
    return PEM.findall(out)


def trusted(cert, helpers):  # duce la o autoritate în care sistemul are deja încredere?
    return openssl(["verify", "-untrusted", helpers], cert.encode()).returncode == 0


def fix_chain():
    """Monitorul trimite alt certificat intermediar decât cel care i-a semnat certificatul.
    Safari îl caută singur, Python nu. Îl luăm de la adresa scrisă în certificat și îl acceptăm
    doar dacă duce la o autoritate în care sistemul are deja încredere."""
    url = urllib.parse.urlsplit(BASE)
    host, port = url.hostname, url.port or 443
    try:
        with socket.create_connection((host, port), timeout=20) as s:
            with CTX.wrap_socket(s, server_hostname=host):
                return  # lanțul e bun, nu schimbăm nimic
    except ssl.SSLCertVerificationError as e:
        why = e.verify_message
    shown = openssl(["s_client", "-connect", "%s:%d" % (host, port), "-servername", host])
    found = PEM.findall(shown.stdout.decode("latin-1"))
    if not found:
        raise RuntimeError("nu am primit certificatul serverului; " + why)
    leaf, got = found[0], []
    current = leaf
    folder = tempfile.mkdtemp()
    helpers, good = os.path.join(folder, "helpers.pem"), os.path.join(folder, "good.pem")
    for _ in range(4):
        info = openssl(["x509", "-noout", "-ext", "authorityInfoAccess"], current.encode())
        link = re.search(r"CA Issuers - URI:(http://\S+)", info.stdout.decode("latin-1"))
        if not link:
            break
        with urllib.request.urlopen(link.group(1), timeout=20) as r:
            new = certs_in(r.read(200000))
        if not new:
            break
        got += new
        current = new[0]
        with open(helpers, "w") as f:
            f.write("".join(got))
        if trusted(leaf, helpers):
            with open(good, "w") as f:  # doar cele verificate, nimic altceva din pachet
                f.write("".join(c for c in got if trusted(c, helpers)))
            CTX.load_verify_locations(cafile=good)
            return
    raise RuntimeError("certificatul nu a putut fi verificat; " + why)


# ---------- cererile către Monitor ----------

def fetch(url):  # reîncearcă de două ori la erori de rețea, 429 sau 5xx
    req = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "application/xml"})
    for wait in (PAUSE * 2.5, PAUSE * 15, None):
        time.sleep(PAUSE)
        try:
            with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            status = e.code
        except Exception as e:
            status = 0
            print("eroare:", e, flush=True)
        if wait is None or (status and status < 500 and status != 429):
            return status, b""
        time.sleep(wait)


def xml_root(data):  # Monitorul pune uneori în nume caractere pe care XML nu le acceptă
    def keep(m):
        code = m.group(1)
        n = int(code[1:], 16) if code[:1] == b"x" else int(code)
        return m.group(0) if n >= 32 or n in (9, 10, 13) else b""
    return ET.fromstring(REF.sub(keep, data))


def tag(el):
    return el.tag.rsplit("}", 1)[-1]


def child(el, name):
    return next((c for c in el if tag(c) == name), None)


def text(el, *path):
    for name in path:
        el = None if el is None else child(el, name)
    return (el.text or "").strip() if el is not None else ""


def absorb(root, net, seen):  # cel mai mic preț al fiecărui produs, în fiecare magazin al lanțului
    for store in root.iter():
        if tag(store) != "RetailStore":
            continue
        if net not in (text(store, "Retailnetwork", "Id"), text(store, "Retailnetwork", "Name")):
            continue
        sid = text(store, "Id")
        products = child(store, "Products")
        for p in (products if products is not None else []):
            try:
                price = float(text(p, "Price") or 0)
            except ValueError:
                continue
            key = (sid, text(p, "Catprod", "Id"))
            if price > 0 and (key not in seen or price < seen[key][0]):
                seen[key] = (price, text(p, "Promo").lower() not in ("", "0", "false", "nu"))


def price_query(zone, net, ids, seen):  # True dacă serverul a răspuns
    query = urllib.parse.urlencode({"lat": zone["lat"], "lon": zone["lon"], "buffer": zone["buffer"],
                                    "csvnetworkids": net, "csvprodids": ",".join(ids), "OrderBy": "price"}, safe=",")
    status, body = fetch(BASE + "/GetStoresForProductsByLatLon?" + query)
    if status == 200:
        try:
            absorb(xml_root(body), net, seen)
            return True
        except ET.ParseError:
            status = -1
    if status in (400, 413, 414) and len(ids) > 1:  # prea multe odată: înjumătățim
        half = len(ids) // 2
        first = price_query(zone, net, ids[:half], seen)
        second = price_query(zone, net, ids[half:], seen)
        return first or second
    print("eroare", net, "cod", status, flush=True)
    return False


def usual_prices(seen):  # cel mai des preț fără promoție; la egalitate, cel mai mic
    by_product = {}
    for (_, pid), (price, promo) in seen.items():
        if not promo:
            by_product.setdefault(pid, []).append(price)
    return {pid: sorted(Counter(v).items(), key=lambda kv: (-kv[1], kv[0]))[0][0] for pid, v in by_product.items()}


# ---------- fișierele și raportul ----------

def load(name, optional=False):
    path = os.path.join(HERE, name)
    if optional and not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_report(lines):
    out = "\n".join(lines) + "\n"
    print(out, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(out)


def listed(title, rows):
    if not rows:
        return []
    more = [f"- și încă {len(rows) - 60}"] if len(rows) > 60 else []
    return ["", f"### {title} ({len(rows)})", ""] + [f"- {r}" for r in rows[:60]] + more


def lei(x):
    return ("%.2f" % x).replace(".", ",")


def save(zone_name, prices):
    chains = [c for c in NETWORKS if prices.get(c)]
    lines = ["{", f' "data": "{TODAY}",', ' "sursa": "Monitorul Prețurilor (monitorulpreturilor.info)",',
             f' "zona": {json.dumps(zone_name, ensure_ascii=False)},', ' "preturi": {']
    for n, chain in enumerate(chains):
        items = sorted(prices[chain].items())
        lines.append(f'  "{chain}": {{')
        lines += [f'   {json.dumps(k)}: {json.dumps(v)}{"," if i < len(items) - 1 else ""}' for i, (k, v) in enumerate(items)]
        lines.append("  }" + ("," if n < len(chains) - 1 else ""))
    lines += [" }", "}"]
    path = os.path.join(HERE, "preturi-zilnice.json")
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(path + ".tmp", path)


def main():
    app, harta = load("date.json"), load("harta-monitor.json")
    previous = load("preturi-zilnice.json", optional=True).get("preturi", {})
    ingredients = {i["id"]: i for i in app["ingredients"]}
    name_of = lambda chain, iid: f"{NAMES[chain]}, {ingredients[iid]['name'] if iid in ingredients else iid}"

    active, by_hand = {}, []  # căsuțele pe care le urmărește robotul
    for chain, cells in harta["produse"].items():
        for iid, cell in cells.items():
            ing = ingredients.get(iid)
            now = ing["prices"].get(chain) if ing else None
            if now is None or abs(now - cell["baza"]) > 0.001 or ing["packSize"] != cell["k"]:
                by_hand.append(name_of(chain, iid))
            else:
                active.setdefault(chain, {})[iid] = (cell, now)

    if BASE.startswith("https"):
        fix_chain()
    found, fails = {}, 0
    for chain, cells in active.items():
        ids = sorted({cell["id"] for cell, _ in cells.values()})
        seen = {}
        for start in range(0, len(ids), CHUNK):
            ok = price_query(harta["zona"], NETWORKS[chain], ids[start:start + CHUNK], seen)
            fails = 0 if ok else fails + 1
            if fails >= 3:  # serverul nu răspunde: nu mai insistăm
                break
        found[chain] = usual_prices(seen)
        if fails >= 3:
            break

    total = sum(len(cells) for cells in active.values())
    fresh = sum(cell["id"] in found.get(chain, {}) for chain, cells in active.items() for cell, _ in cells.values())
    if not total or fails >= 3 or fresh < MIN_FOUND * total:
        write_report([f"## Prețuri din Monitor, {TODAY}: NU s-a schimbat nimic", "",
                      f"Au venit doar {fresh} din {total} prețuri. Monitorul pare să nu răspundă; rămân prețurile de dinainte."])
        print(f"::error::Monitorul a dat doar {fresh} din {total} prețuri")
        return 1

    prices, changed, jumps, table = {}, [], [], []
    for chain, cells in active.items():
        counts = Counter()
        for iid, (cell, now) in cells.items():
            old = previous.get(chain, {}).get(iid)
            if old and (old.get("b") != now or old.get("k") != cell["k"]):
                old = None
            price = found[chain].get(cell["id"]) if chain in found else None
            value = None if price is None else round(price * cell["k"] / cell["marime"], 2)
            if value is not None and abs(value / now - 1) > MAX_JUMP:
                jumps.append(f"{name_of(chain, iid)}: {lei(now)} în aplicație, {lei(value)} în Monitor ({cell['nume']})")
                counts["salt"] += 1
                value = None
            if value is None:
                if old and (date.fromisoformat(TODAY) - date.fromisoformat(old["v"])).days <= KEEP_DAYS:
                    prices.setdefault(chain, {})[iid] = old
                    counts["pastrate"] += 1
                continue
            before = old["p"] if old else now
            entry = {"p": value, "b": now, "k": cell["k"], "v": TODAY}
            if abs(value - before) > SAME:
                # de când e prețul acesta; la prima citire nu știm ziua, doar că s-a schimbat după prețurile din date.json
                entry["s"] = TODAY if old else app["pricesDate"]
                changed.append(f"{name_of(chain, iid)}: {lei(before)} → {lei(value)}")
                counts["schimbate"] += 1
            elif old and old.get("s"):
                entry["s"] = old["s"]
            prices.setdefault(chain, {})[iid] = entry
            counts["gasite"] += 1
        table.append(f"| {NAMES[chain]} | {len(cells)} | {counts['gasite']} | {counts['schimbate']} "
                     f"| {counts['pastrate']} | {counts['salt']} |")

    save(harta["zona"]["nume"], prices)
    write_report([f"## Prețuri din Monitor, {TODAY}", "",
                  "| Lanț | urmărite | luate azi | schimbate | păstrate (lipsă azi) | salt peste 30% |",
                  "|---|---|---|---|---|---|"] + table
                 + listed("Prețuri schimbate", changed)
                 + listed("Salt peste 30%, neluate (de verificat)", jumps)
                 + listed("Schimbate de mână în date.json, robotul nu le atinge", by_hand))
    return 0


if __name__ == "__main__":
    sys.exit(main())
