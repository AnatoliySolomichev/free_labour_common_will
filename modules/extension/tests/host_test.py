#!/usr/bin/env python3
"""Хост native messaging расширения (extension.md §3): кадры, белый список, ответы.

Говорит с `bc native-host` так же, как браузер: 4 байта длины в порядке байтов
машины и JSON. Проверяет чтение картин, запись заметок в ветку браузера,
отказ во всём, чего нет в белом списке, и слова о чужом в своей цепи
(sync.md §10.11.7): вор с копией устройства пишет в ветку браузера.

Запуск: host_test.py BC КАТАЛОГ_ДАННЫХ URL_АГРЕГАТОРА [--theft] [МАНИФЕСТ_ХОСТА…]

С --theft — ещё и вор: развилка остаётся в цепи на агрегаторе, поэтому той же
личностью окно в браузере потом не проверяют.

С манифестами хост запускается, как его запускает браузер: скриптом из `path`
последнего манифеста и с аргументами того браузера, чей это манифест, — так
проверяется и установка (extension.md §5.1).
"""
import json
import shutil
import struct
import subprocess
import sys

VIDEO = "https://youtu.be/dQw4w9WgXcQ?t=30"
SHOP = "https://www.ozon.ru/product/power-bank-xiaomi-20000-123456789/"
BROWSER_LEAF = 2147483648
ORIGIN = "chrome-extension://dmmadjknblhkhcfhjblkaikanclebljf/"   # из key в manifest.json
ADDON_ID = "bc@free-labour.org"                                     # browser_specific_settings там же

failed = 0


def check(what, fact, want):
    global failed
    if fact == want:
        print(f"   ✓ {what}")
    else:
        print(f"   ✗ {what}: получили «{fact}», ждали «{want}»")
        failed = 1


def main():
    args = sys.argv[1:]
    theft = "--theft" in args
    args = [a for a in args if a != "--theft"]
    bc, data, via = args[:3]
    command = [bc, "--data-dir", data, "native-host", "--via", via, ORIGIN]
    # Chromium даёт хосту происхождение расширения, Firefox — путь к манифесту и
    # идентификатор расширения.
    for path in args[3:]:
        with open(path, encoding="utf-8") as f:
            manifest = json.load(f)
        if "allowed_extensions" in manifest:
            check("манифест Firefox: имя хоста и чьё расширение", (manifest["name"], manifest["allowed_extensions"]),
                  ("org.free_labour.bc", [ADDON_ID]))
            command = [manifest["path"], path, ADDON_ID]
        else:
            check("манифест Chromium: имя хоста и чьё расширение", (manifest["name"], manifest["allowed_origins"]),
                  ("org.free_labour.bc", [ORIGIN]))
            command = [manifest["path"], ORIGIN]
    def start():
        return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    host = start()
    next_id = iter(range(1, 1000))

    def frame(body):
        host.stdin.write(struct.pack("=I", len(body)) + body)
        host.stdin.flush()
        size = struct.unpack("=I", host.stdout.read(4))[0]
        return json.loads(host.stdout.read(size))

    def ask(cmd, **fields):
        return frame(json.dumps({"id": next(next_id), "cmd": cmd, **fields}).encode())

    me = ask("whoami")
    check("кто я — цепь и ветка браузера", (me["ok"], len(me["data"]["chain"]), me["data"]["leaf"]),
          (True, 64, BROWSER_LEAF))
    check("ключ страницы", ask("key", subject=VIDEO)["data"]["key"], "yt:dQw4w9WgXcQ")
    check("лайк", ask("like", subject=VIDEO)["ok"], True)
    check("комментарий", ask("comment", subject=VIDEO, text="из расширения \"с кавычками\"")["ok"], True)
    picture = ask("show", subject=VIDEO)
    check("картина: свой лайк", picture["data"]["reactions"]["me"], {"plus": 1, "minus": 0})
    check("картина: свой комментарий", picture["data"]["comments"][0]["text"], "из расширения \"с кавычками\"")
    check("отзыв о товаре", ask("review", subject=SHOP, stars=4, text="держит заряд")["ok"], True)
    reviews = ask("reviews", subject=SHOP)
    check("картина товара", (reviews["data"]["product"], reviews["data"]["reviews"][0]["stars"]),
          ("ozon:123456789", 4))
    denied = ask("transfer", subject="x")
    check("перевод расширению нельзя", (denied["ok"], "нельзя" in denied["error"]), (False, True))
    check("не JSON — отказ, хост жив", frame(b"{oops")["ok"], False)
    check("после отказа хост отвечает", ask("key", subject="t.me/durov/42")["data"]["key"], "tg:durov/42")
    check("своя цепь: чужого нет", ask("check")["data"]["warnings"], [])

    host.stdin.close()
    check("хост закончил, когда браузер закрыл канал", host.wait(timeout=10), 0)

    listed = subprocess.run([bc, "--data-dir", data, "list", "--leaf", str(BROWSER_LEAF)],
                            capture_output=True, text=True).stdout
    check("заметки легли в ветку браузера", listed.count("[Note]"), 3)
    if not theft:
        return failed

    # Вор с копией устройства пишет в ветку браузера. Новый сеанс окна: запись
    # хозяина сталкивается с блоком вора, и в ответе — предупреждение о развилке;
    # проверка своей цепи называет ту же ветку.
    thief = data + "-thief"
    shutil.copytree(data, thief)
    subprocess.run([bc, "--data-dir", thief, "social", "like", "https://example.org/thief",
                    "--leaf", str(BROWSER_LEAF), "--via", via], capture_output=True, check=True)
    host = start()
    liked = ask("like", subject="https://example.org/owner")
    check("запись проходит и говорит о развилке", (liked["ok"], "два разных блока" in liked["error"]), (True, True))
    warned = ask("check")["data"]["warnings"]
    check("проверка называет ветку браузера",
          (len(warned), warned[0].startswith("внимание:"), f"у ветки {BROWSER_LEAF} " in warned[0]), (1, True, True))
    host.stdin.close()
    host.wait(timeout=10)
    return failed


if __name__ == "__main__":
    sys.exit(main())
