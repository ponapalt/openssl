# OpenSSL（ponapalt フォーク）

SSP 向けに、古いコンパイラと古い Windows でも動くように手を入れた OpenSSL のフォーク。
本家との差分は主に `Configurations/50-win-msvc2013.conf`、`fixmakefile.pl`、ルートの bat。

## ビルド（Windows、VC6）

1. zlib を先に用意する。`https://github.com/ponapalt/zlib` を、このリポジトリと同じ階層（`..\zlib`）にクローンし、VC6 で静的ライブラリを作る。

   ```
   cd ..\zlib
   call vcvars32
   nmake -f win32\Makefile.msc zlib.lib
   ```

   `openssl.bat` は `--with-zlib-include=../zlib/ --with-zlib-lib=../zlib/zlib.lib` で、これを読む。

2. このリポジトリの直下で `openssl.bat` を実行する。中身は次のとおり。
   - `call vcvars32`（PATH 上の VC6 = `Microsoft Visual Studio\VC98`）
   - `perl Configure VC-WIN32-MSVC2013 ...`（Strawberry Perl）
   - `fixmakefile.pl` で makefile を書き換える（`/MT`、最適化、`/WX` などを外す）。引数なしでリリース（UNICODE）、`-d` でデバッグ、`-m` で MBCS。
   - `jom`（nmake 互換の並列 make。PATH 上にあること）でビルドし、出力は `tee.pl` で `build.log` にも書く。並列なので、ログは複数ファイル分が入り混じる。

3. できるもの: `libcrypto.lib`、`libssl.lib`（静的、`/MT`）、`apps\openssl.exe`、`test\*.exe`。
   全体で 20 分ほどかかる。`apps\openssl.exe version -a` で、platform が `VC-WIN32-MSVC2013`、compiler に `-D"ZLIB"` が入っていれば成功。

## 注意

- jom の出力は `tee.pl` を通るので、bat の終了コードはビルドの成否を表さない。`build.log` で `: error` や `fatal error` を探して確かめる。
- Claude Code の PowerShell から呼ぶときは、`cmd /c "cd /d <このフォルダの絶対パス> && call <このフォルダの絶対パス>\openssl.bat > log 2>&1"` のように bat を絶対パスで呼ぶ。`openssl.bat` だけだと、バックグラウンド実行で見つからないことがある。
- デバッグ情報は `/Z7`（各 `.obj` に埋め込む）。`/Zi` だと並列コンパイルで共有の `.pdb` を取り合って壊れる（VC6 には `/FS` がない）ので、`fixmakefile.pl` で `/Zi` を使わないようにしている。
- やり直すときは `openssl-clean.bat`（`git clean -fdx` を含むので、追跡していないファイルはすべて消える）。`openssl-git-reset.bat` は `origin/master` に hard reset するので、コミットしていない変更は消える。
- 成果物は `.gitignore` で除いてある（`*.obj`、`*.lib`、`*.exe`、`*.pdb`、`makefile*`、`/build.log` など）。
