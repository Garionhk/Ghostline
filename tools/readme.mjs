// The README.txt that comes with the ready-to-run folders.

import { writeFileSync } from "node:fs";
import { join } from "node:path";

/** What only some systems need to know, in the three languages. */
const EXTRA = {
  darwin: [
    `
The first start on a Mac
  Ghostline has no Apple certificate, so macOS blocks it at first. Open Terminal, type
      xattr -dr com.apple.quarantine
  followed by a space, drag the Ghostline folder into the window and press Enter.
`,
    `
在 Mac 上首次執行
  Ghostline 沒有 Apple 憑證，因此 macOS 會先行阻擋。請開啟「終端機」，輸入
      xattr -dr com.apple.quarantine
  後加一個空格，再將 Ghostline 資料夾拖入視窗並按 Enter。
`,
    `
在 Mac 上首次运行
  Ghostline 没有 Apple 证书，因此 macOS 会先行阻止。请打开“终端”，输入
      xattr -dr com.apple.quarantine
  后加一个空格，再将 Ghostline 文件夹拖入窗口并按回车。
`,
  ],
  linux: [
    `
Linux needs WebKitGTK 4.1, which most desktops have. If Ghostline does not start:
      Ubuntu, Mint, Debian:  sudo apt install libwebkit2gtk-4.1-0
      Fedora:                sudo dnf install webkit2gtk4.1
      Arch, Manjaro:         sudo pacman -S webkit2gtk-4.1
`,
    `
Linux 需要 WebKitGTK 4.1，多數桌面環境已內建。若無法執行：
      Ubuntu, Mint, Debian:  sudo apt install libwebkit2gtk-4.1-0
      Fedora:                sudo dnf install webkit2gtk4.1
      Arch, Manjaro:         sudo pacman -S webkit2gtk-4.1
`,
    `
Linux 需要 WebKitGTK 4.1，大多数桌面环境已自带。如果无法运行：
      Ubuntu, Mint, Debian:  sudo apt install libwebkit2gtk-4.1-0
      Fedora:                sudo dnf install webkit2gtk4.1
      Arch, Manjaro:         sudo pacman -S webkit2gtk-4.1
`,
  ],
};

const EVERYWHERE = [
  `Start the program for the computer you are using:
  Windows   Ghostline.exe
  Mac       Ghostline.app
  Linux     Ghostline-linux
All of them use the same identity, contacts and messages.`,
  `請依照您使用的電腦執行對應的程式：
  Windows   Ghostline.exe
  Mac       Ghostline.app
  Linux     Ghostline-linux
它們共用相同的身分、聯絡人與訊息。`,
  `请根据您使用的电脑运行对应的程序：
  Windows   Ghostline.exe
  Mac       Ghostline.app
  Linux     Ghostline-linux
它们共用相同的身份、联系人和消息。`,
];

const STICK = [
  `
The USB stick
  Format it as exFAT, which Windows, Mac and Linux can all use. On FAT32, Linux
  usually refuses to start programs. Formatting erases everything on the stick.
  If Linux does not start Ghostline with a double click, open a terminal in this
  folder and type  ./Ghostline-linux
  Use Ghostline on one computer at a time.
`,
  `
隨身碟
  請格式化為 exFAT，Windows、Mac 與 Linux 都能使用。若為 FAT32，Linux 通常會拒絕執行
  程式。格式化會清除隨身碟上的所有內容。
  若在 Linux 上按兩下無法執行，請在此資料夾中開啟終端機並輸入  ./Ghostline-linux
  一次只能在一台電腦上使用 Ghostline。
`,
  `
U 盘
  请格式化为 exFAT，Windows、Mac 和 Linux 都能使用。如果是 FAT32，Linux 通常会拒绝运行
  程序。格式化会清除 U 盘上的所有内容。
  如果在 Linux 上双击无法运行，请在此文件夹中打开终端并输入  ./Ghostline-linux
  一次只能在一台电脑上使用 Ghostline。
`,
];

/**
 * Explain the folder `out`, which is for these systems (named as in Node.js).
 * Without a `program` it holds one for each of them.
 */
export function writeReadme(out, systems, program) {
  const extra = (language) =>
    [program ? "" : STICK[language], ...systems.map((system) => EXTRA[system]?.[language] ?? "")].join("");
  const start = (language) =>
    program
      ? [`Start ${program}. `, `執行 ${program} 即可，`, `运行 ${program} 即可，`][language]
      : `${EVERYWHERE[language]}\n\n`;
  const text = `Ghostline (portable)
====================

${start(0)}Nothing is installed.

Everything is in this folder:
  data   your identity, contacts, messages and settings, encrypted with your
         passphrase. Created at the first start.
  tor    used to reach contacts over the internet.

Free for noncommercial use; selling it is not allowed. See the folder "licences".

To take Ghostline with you, copy or move this whole folder, for example to a
USB stick.

Important
  - Never use two copies of the "data" folder, and never go back to an older
    copy. Both weaken the encryption and messages will get lost. Move the
    folder instead of copying it once you have an identity.
  - Close Ghostline before you remove the USB stick.
  - Nobody can recover a forgotten passphrase.
  - Files you save from Ghostline are not encrypted any more.
${extra(0)}

Ghostline（免安裝版）
====================

${start(1)}無須安裝。

所有內容都在此資料夾中：
  data   您的身分、聯絡人、訊息與設定，以您的通行密語加密。首次執行時建立。
  tor    用於透過網際網路聯絡對方。

可免費用於非商業用途，不得販售。詳見「licences」資料夾。

若要隨身攜帶，請將整個資料夾移至隨身碟等位置。

重要事項
  - 請勿同時使用兩份「data」資料夾，也不要還原舊的副本，否則會削弱加密並遺失
    訊息。建立身分之後，請移動資料夾，不要複製。
  - 拔除隨身碟之前，請先關閉 Ghostline。
  - 忘記通行密語將無法復原。
  - 從 Ghostline 另存的檔案不再受到加密保護。
${extra(1)}

Ghostline（便携版）
====================

${start(2)}无需安装。

所有内容都在此文件夹中：
  data   您的身份、联系人、消息和设置，以您的口令加密。首次运行时创建。
  tor    用于通过互联网联系对方。

可免费用于非商业用途，不得出售。详见“licences”文件夹。

若要随身携带，请将整个文件夹移动到 U 盘等位置。

重要事项
  - 请勿同时使用两份“data”文件夹，也不要还原旧的副本，否则会削弱加密并丢失消息。
    创建身份之后，请移动文件夹，不要复制。
  - 拔出 U 盘之前，请先关闭 Ghostline。
  - 忘记口令将无法恢复。
  - 从 Ghostline 另存的文件不再受加密保护。
${extra(2)}`;
  // The byte order mark lets old versions of Notepad show the Chinese text.
  const newline = systems.includes("win32") ? "\r\n" : "\n";
  writeFileSync(join(out, "README.txt"), `\uFEFF${text.replaceAll("\n", newline)}`);
}
