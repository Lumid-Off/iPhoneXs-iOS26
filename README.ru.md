# iPhone XS (`iPhone11,2` / `D321AP`) — Порт iOS `26.0.1` (`23A355`)

[English](README.md) | [Русский](README.ru.md)

Порт **iOS `26.0.1` (`23A355`, Darwin `25.0.0`, `RELEASE_ARM64_T8020`)** на **iPhone XS** (`iPhone11,2`, плата `D321AP`, Apple A12 Bionic `T8020`, `CPID 0x8020`, `BDID 0x0e`) в режиме неразрушающего APFS Dual-Boot на `/dev/disk0s2` без затрагивания основной iOS на `/dev/disk0s1`.

---

## 1. Статус железа на физическом `D321AP`

| Подсистема | Статус | Реализация |
|---|---|---|
| **XNU `25.0.0` (`23A355`) + 13 кекстов `D321AP`** | **Работает** | Zero-shift релокатор `MH_FILESET` (`scripts/relink_kexts.py`): переносит 6 нативных кекстов `23A355` (`iPhone12,3`) + 7 кекстов `18.7.12` (`iPhone11,2`, по карте из `194,159` символов) в полости 20 удалённых iPad-кекстов (`DATA_EXT = 0`, сохранена фаза `4 KB` страниц, обновлены `442,093` PAC/64-bit chained fixups и `#pragma pack(4)` `kmod_info.address` `+0x9c`). |
| **Дисплей (`5.8"` OLED `2436×1125` `@3x`, `60 fps`)** | **Работает** | `AppleMobileDispH11P` (`disp0,t8020`) + `AppleSummitLCD` (`lcd,summit`) + `AppleAcornDisplayPMU` (`i2c3/display-pmu @ 0x2a`). Консоль `vcputc` отключает `gc_enabled = 0` только при `kPEReleaseScreen` (`w2 == 5`) в момент захвата `IOMobileFramebuffer` со стороны `CAWindowServer` и включает `gc_enabled = 1` при любом `panic`. |
| **GPU (`Apple A12 G11P` / `AGXMetalA12`, `60 fps`, Liquid Glass и Blur)** | **Работает** | `AGXFirmwareKextG11PRTBuddy` + `armfw_g11p.im4p` (`26.0.1`) + гибридный `Cryptex1,SystemOS` (`scripts/update_gpu_cryptex_usb.py`): `arm64e` `dyld_shared_cache` от `iPad11,2` `23A355` (`AGXMetalA12.bundle`) + `applegpu_g11p` (`0x01000013 / 0x72`) `QuartzCore.framework/default.metallib` + `@3x` `.car` ассеты от `iPhone12,3`. Удалены 35 thin-архивов A13 `G12P` (`0x01000013 / 0xd2`) для `AIR64` фолбэка через `MTLCompilerService`. |
| **Мультитач (`spi1/multi-touch`, `hid-transport,k1`)** | **Работает** | **(1)** Убраны 12 инструкций 1-битного усечения `and w8, w8, #0x1` в `AppleAcornDisplayPMU::configureFromDT` (`0x027D8E28..0x027D9454`), восстановлены Acorn Reg `0x22` (`seq_trg = 0x04`) и Reg `0x05` (`enable = 0x09 -> 0x0F`, линия питания Touch TX boost bit 3 `0x08`); **(2)** `aht_get_mt_personality` (`0x02045DE0`) публикует `"C1R1FC0,3\0"` (`FW 0x0953`), когда Stage-2 `iBEC` удаляет `hid-merge-personality`; **(3)** `aid_try_preload_mtfw` (`0x0213C724`) + `0x01FC2350` `nop` предзагружает `D321_Multitouch.im4p` (`XS26MTFW` из `RAMDisk`) через `OSUnserializeXML`. |
| **Wi-Fi (`BCM4377`, `wlan-pcie,bcm4377`)** | **Работает** | Поиск сетей, WPA2/WPA3, DHCP, интернет. На RootFS ставятся `DriverKit` `dyld_shared_cache_arm64e` + 42 файла прошивки `C-4377__s-B2` (`16.20.382`, `aladdink.trx`) + `{aladdink,geniek}-PlatformConfig.plist`, прошедшие `IOFileValidation` (`build/stage2/wifi_bt_d321ap_26.xs26ar`). |
| **Bluetooth (`BCM4377B2`, `bluetooth,n88`)** | **Работает** | PCIe `AppleBluetoothModule` + 16 файлов прошивок `BCM4377B2` (`21.1.238`). |
| **Модем (`Intel XMM7560` / `ICE18`, `baseband,d101`, `BbChipID 0x5E`)** | **Инициализируется** | PCIe `AppleBasebandD101` / `AppleBasebandPCIICEControl` / `AppleBasebandPCIICEPDP` + read-only сбор (`scripts/sync_system26_usb.py`) `ICE18*.bbfw`, персонализированных `psi_ram.bin` и `bbticket.der` с `/dev/disk0s1` в `Preboot26` и `System26`. |
| **USB (`480 Mbps` Lightning) и зарядка VBUS** | **Работает** | Энумерация `usbmuxd` (`lockdownd` `:62078`, `restored_external`, демон `/usr/sbin/xs26_diag` на `usbmuxd:2222`) + зарядка без SEP/AIDBus рукопожатия (`Port-Lightning::getVBUSDetect`, `IOAccessoryManager::isBootedFromRamDisk`, `IOAccessoryDock9Pin`, `AccessoryUSBConnectShim::publishResourcesGated`). |
| **NVMe, Dual-Boot APFS, Аудио, Вибро, Зарядки, PMU** | **Работает** | `AppleANS2CGNVMeController`, 7-томный APFS `Container26` на `/dev/disk0s2`, изоляция `/dev/disk0s1` в `AppleAPFSContainerScheme::probe`, live-mount незапечатанного `System` (`handle_live_fs_mount`), пропуск `FSIOC_KERNEL_ROOTAUTH`, `ver=2` Static TrustCache (`4,110` CDHash, `caps=0x7` Launch Constraints), `AppleSPMIPMU`, `AppleARMRTC`, `AppleCS42L75Audio`, `AppleCS35L27Amp`, `AppleHapticsSupportCallan`, `AppleC26Charger`, `AppleSMCWirelessCharger`, `AppleAD5860`, `AppleIDV`. |
| **SEP (`18.7.12` Normal OS `sepi`) и активация Apple** | **Не работает (Panic)** | `--dualboot` (без SEP) стабильно загружается в GUI `Setup.app`, но серверная активация (`mobileactivationd`) требует аппаратной аттестации SEP. `--dualboot-sep` падает в `@SEPROMPanicBuffer.cpp:71` при вызове `seputil` -> `bootSEP` (разбор ниже). |

---

## 2. Матрица доноров

- **Ядро, сопроцессоры A12 SoC/GPU, `Cryptex1,SystemOS` (`AGXMetalA12` DSC + `G11P` `QuartzCore.metallib`), Restore Ramdisk:**
  iPad mini 5 (`iPad11,2` / `J211AP`) — `iPad_Spring_2019_26.0.1_23A355_Restore.ipsw`
  `https://updates.cdn-apple.com/2025FallFCS/fullrestores/093-44453/A327B452-6012-47D2-B0B4-B0C75682667D/iPad_Spring_2019_26.0.1_23A355_Restore.ipsw`
- **Userland (`RootFS` + `Cryptex1,AppOS`), `@3x` `.car` ассеты, 6 нативных кекстов `23A355`:**
  iPhone 11 Pro (`iPhone12,3` / `D421AP`) — `iPhone12,3,iPhone12,5_26.0.1_23A355_Restore.ipsw`
  `https://updates.cdn-apple.com/2025FallFCS/fullrestores/093-44804/921E3C8D-1CE1-4C74-899F-2829E5C29E9D/iPhone12,3,iPhone12,5_26.0.1_23A355_Restore.ipsw`
- **`D321AP` DeviceTree, `BuildManifest`, периферийные прошивки (`AOP`, `Multitouch`, `Callan`, `Haptics`, `WirelessPower`, `SEP`), 7 кекстов `18.7.12`:**
  iPhone XS (`iPhone11,2` / `D321AP`) — `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`
  `https://updates.cdn-apple.com/2026WinterFCS/6cd704b1-a653-4be2-a909-507c6058dcbb/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`

---

## 3. Текущая проблема: `--dualboot-sep` (`SEPROM` Panic `@SEPROMPanicBuffer.cpp:71`)

### Почему нужен Normal OS SEP
В режиме `--dualboot` (`sepfw-load-at-boot = 0`) система загружается до `Setup.app` с рабочими `60 fps` Metal, тачем, Wi-Fi и USB, но `mobileactivationd` возвращает `Unable to Activate`, поскольку без запущенного Normal OS SEP (`sepi`) невозможна аппаратная генерация FairPlay/AKS-запроса активации.

Запускать `rsepfirmware` в Stage-2 `iBEC` нельзя: это переводит физический A12 SEP из `SEPROM` в `RestoreSEP` (`rsep`), где отсутствуют сервисы ОС (`sks`/`xars`/`scrd`), после чего userland `/usr/libexec/seputil` уже не может загрузить `sepi`. Поэтому XNU стартует без `rsepfirmware`, а `seputil` отправляет `18.7.12` `sepi` в `SEPROM` через Selector `6` `AppleSEPUserClient` на `T ≈ 7.3` с.

### Что уже решено на пути `--dualboot-sep`
1. **Дедлоки `launchd` до запуска `seputil`:** runtime-флаг `"sep-booted"` (`is_sep_ready` / `mark_sep_booted` @ `0xfffffff0095fe68c`) держит `AppleSEPKeyStore::shouldUseSEP` и `AppleSEPCredentialManager::isSEPAvailable/shouldUseSEP` равными `0` и ограничивает ожидания `xars` (`50 ms`) / `scrd` (`67 ms`) до старта SEP, переключая их на `45 s` / `68.7 s` после `sep-booted = true`.
2. **Отсутствие `/chosen/memory-map` `"SEPFW"` и зависание `cpm_allocate`:** `sep_alloc_sepfw_mem` (`0x025E7678`) выделяет `8 MiB` `16 KiB`-выровненный scatter-gather `IOBufferMemoryDescriptor` (`options = 0x03`) и мапит его через `IOMemoryDescriptor::map(0)` (`sep_map_sepfw_mem`, `0x025E7684`).
3. **Подпись под живой `SNON` (`SepNonce`) на каждом буте:** `scripts/fetch_im4m.py --live` читает живые `NONC` + 20-байтный `SNON` из Stage-2 `iBEC` (`irecovery -q`), подписывает `sep-firmware_live.img4` у Apple TSS, дописывает `XS26SEPI` после `XS26MTFW` в `RAMDisk`, а `sep_copyin_hook` (`0x025E6FFC` -> `0xfffffff00a543660`) читает `"RAMDisk"` через `[this + 0xa8]->getProperty("RAMDisk")`.

### Что осталось починить
1. **Отдельный буфер манифеста `IM4M` в `AppleSEPFirmware::initWithMemory` (`0xfffffff0095eaf88`):**
   - На `0xfffffff0095eafec..0xfffffff0095eaff0` вызывается `0xfffffff0095eb718` (`_setupSepFirmwareManifest`), который до `_copyInData` выделяет отдельные дескрипторы манифеста `[this + 0xc0]` / `[this + 0xc8]` по структуре `x21`, посчитанной в userland `seputil` по старому файлу `sep-firmware.img4` на `Preboot26` (`SNON = 00..00`).
   - Внутри `_copyInData` (`0xfffffff0095eb7b4`) на `0xfffffff0095eb864` (`ldp x0, x8, [x20, #0xc0]`) в `[this + 0xc0]`/`[this + 0xc8]` копируется старый `IM4M` с нулевым `SNON`, тогда как `sep_copyin_hook` перезаписывает только `[this + 0x90]` (`_sep_firmware_map`).
   - **Что сделать:** перехватить вход в `AppleSEPFirmware::initWithMemory` (`0xfffffff0095eaf88`) или распарсить ASN.1 `IMG4` внутри `XS26SEPI` на `IM4P` и live-`SNON` `IM4M`, обновив **оба** буфера: `[this + 0x90]` (payload) и `[this + 0xc0]`/`[this + 0xc8]` (манифест и его размер).
2. **Физическая непрерывность `SEPFW` для `SEPROM` `Tz0` / `dart-sep`:**
   - Проверить, принимает ли физический A12 `SEPROM` (`SEP accepted Tz0 -> SEP status: 2 -> SEP booting`) scatter-gather буфер или требует физически непрерывный регион `SEPFW` (резервируется в `/chosen/memory-map` `"SEPFW"` на раннем старте до фрагментации RAM без запуска `rsepfirmware`).
3. **Состояние `SNON` / `BPR` при переходе Stage-2 `iBEC` -> `bootx`:**
   - Проверить, не ротируется ли `SNON` в `SEPROM` между `irecovery -q` в `iBEC` и вызовом `AppleSEPBooter::bootSEP`.

---

## 4. Состав репозитория

- `build/` — Готовые собранные артефакты:
  - `kernelcache.d321ap_26.im4p` — Пропатченное ядро Darwin `25.0.0` (13 кекстов `D321AP` + 68 патчей + 21 `arm64e` трамплин)
  - `DeviceTree.d321ap_26_{ramdisk,dualboot,dualboot_console,dualboot_sep,touchdiag}.{raw,im4p}` — Гибридные `D321AP` DeviceTree
  - `trustcache_26_full_dualboot.{raw,im4p}` (`ver=2`, `4,110` CDHash с Launch Constraints) и `trustcache_diag.{raw,im4p}` (`ver=1`, `359` CDHash)
  - `ramdisk_mtfw_dualboot.{raw,im4p}` — `XS26MTFW` in-kernel бандл прошивки тача `D321_Multitouch`
  - `coproc_26_d321ap/*.im4p` — Все 12 `.im4p` прошивок сопроцессоров `D321AP` + Darwin 25 и SEP
  - `stage2/wifi_bt_d321ap_26.xs26ar` (`DriverKit` `arm64e` DSC + `BCM4377` Wi-Fi/BT) и `d321ap_board_support.tar.gz` (аудио/вибро профили `D321AP`)
  - `xs26_diag` (`arm64e` демон `usbmuxd:2222`), `symmap_18_to_26.json` (`194,159` символов), `symmap_p11_26_to_m5_26.json`, `meta_*.json`
- `patches/` — Отдельные спецификации всех патчей:
  - [`patches/PATCHES.md`](patches/PATCHES.md) — Таблица всех 68 статических патчей, 27 хуков, 21 `arm64e` трамплина, 13 кекстов, DeviceTree и userland
  - [`patches/kernel_static_patches.json`](patches/kernel_static_patches.json) — JSON всех бинарных патчей и хуков ядра
  - [`patches/kernel_trampolines.s`](patches/kernel_trampolines.s) — Дизассемблированный `arm64e` листинг всех 548 инструкций трамплинов (`0xfffffff00a543000`)
  - [`patches/ported_kexts_d321ap.json`](patches/ported_kexts_d321ap.json), [`patches/devicetree_d321ap_26.json`](patches/devicetree_d321ap_26.json), [`patches/system26_userland_patches.json`](patches/system26_userland_patches.json)
- `devicetrees/` и `manifests/` — Исходные DeviceTree доноров и `BuildManifest.plist`
- `scripts/` — Релокатор ядра, генератор DeviceTree, клиент TSS, USB Dual-Boot инсталлятор и оффлайн-верификатор в bare-metal QEMU `arm64e` EL1
- [`AGENTS.md`](AGENTS.md) — Инструкции, карта адресов, инварианты и план отладки SEP для ИИ-агентов

---

## 5. Запуск и сборка

### Зависимости (macOS + Xcode Command Line Tools)
```bash
brew install blacktop/tap/ipsw libirecovery libimobiledevice qemu
```

### Бут из готовых артефактов `build/` (из Stage-2 `iBEC`, `IBFL=0x3c`)
```bash
# 1. Получить персональный IM4M-тикет под свой iPhone XS
PYTHONPATH=scripts python3 scripts/fetch_im4m.py --out build/manifest_live.im4m

# 2. Упаковать готовые IM4P в персональные IMG4 и загрузить телефон
./scripts/pack_and_send.sh --dualboot       # Рабочий NAND Dual-Boot без SEP (60fps GUI + Touch + Wi-Fi + USB)
./scripts/pack_and_send.sh --dualboot-sep   # Экспериментальный NAND Dual-Boot с live-SNON 18.7.12 SEP
```

### Изменение патчей ядра и оффлайн-проверка в QEMU `arm64e` EL1
```bash
PYTHONPATH=scripts python3 scripts/fetch_donors.py
PYTHONPATH=scripts python3 scripts/relink_kexts.py
PYTHONPATH=scripts python3 scripts/verify_offline.py
```

> **Размеры разделов NAND:** `skip_ios16_apfs_container` (`scripts/relink_kexts.py`), `DISK0S1_BYTES` / `DISK0S2_BYTES` (`scripts/install_dualboot_usb.py`) и `Size` в `xnu-root-matching` (`scripts/build_dtree.py`) заданы под разметку **256 GB** (`disk0s1 = 168,778,792,960 B`, `disk0s2 = 87,220,137,984 B`). Для устройств на 64 GB или 512 GB обновите эти константы под свои размеры GPT перед пересборкой.
