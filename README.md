# python-c2-framework

> AES-256 で暗号化した通信を、隔離環境で学ぶクライアント・サーバーの教材。

`Python`&nbsp;&nbsp;`AES-256`&nbsp;&nbsp;`MIT`

───────────────

## Overview

AES-256 暗号化を使ったクライアント・サーバー通信システムの教材。管理された隔離環境で、暗号化通信・リモートコマンド実行・セキュアなファイル転送の仕組みを学べる。

## Features

- AES-256-CBC による暗号化通信
- リモートコマンド実行
- 暗号化ファイル転送
- 複数クライアント対応

## Stack

| 項目 | 詳細 |
|------|------|
| 暗号化 | AES-256-CBC |
| プロトコル | TCP/IP ソケット |
| 既定ポート | 4444 |
| 言語 | Python 3.8 以上 |

## Usage

```bash
pip install pycryptodome
python3 server.py          # サーバー
python3 client.py <IP> 4444  # クライアント
```

サーバー側で `list` / `interact <n>` を使い、接続中のクライアントと対話する。

## Notice

本ツールは、自分が所有する機器と、明示的に許可された隔離環境・仮想マシン内でのみ使用すること。無許可のシステムや公共ネットワークへの展開は行わない。適用される法律・規制の遵守は利用者の責任となる。

## License

MIT License — 誰でも自由に利用・改変・再配布できる。詳細は [LICENSE](LICENSE) を参照。

───────────────

<sub>MIT License · JP-WHack</sub>
