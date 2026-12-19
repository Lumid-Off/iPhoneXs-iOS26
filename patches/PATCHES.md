# Complete Patch Reference — iPhone XS (`D321AP`) iOS `26.0.1` (`23A355`)

Базовое ядро: **`iPad11,2` (`J211AP`) iOS `26.0.1` (`23A355`, Darwin `25.0.0`, `RELEASE_ARM64_T8020`)** (`VA - file_offset = 0xfffffff007004000`, zero-shift `DATA_EXT = 0`).

Все смещения, байты и дизассемблированные инструкции ниже автоматически верифицированы по бинарному диффу `kernels/mini5_26_0_1.raw` → `build/kernelcache.d321ap_26.raw`.

## 1. Портированные и релинкованные кексты `D321AP` (13 кекстов)

20 неиспользуемых iPad-кекстов вычищены на месте (`zero-shift cavity allocation`), а на их место с сохранением 12-битной фазы `4 KB` страниц (`(new_va & 0xfff) == (old_va & 0xfff)`) помещены 13 аппаратных кекстов iPhone XS (`ADRP=10,840`, `External BL/B=6,444`, `ADR=3`, `Chained Fixups=13,104`, обновлены `LC_FILESET_ENTRY`, `__PRELINK_INFO` и `#pragma pack(4)` `kmod_info.address` `+0x9c`):

| Kext Bundle ID | Донор | `__TEXT` VA | `__TEXT_EXEC` VA | `__DATA` VA | Назначение на `D321AP` |
|---|---|---|---|---|---|
| `com.apple.driver.AppleSummitLCD` | `iPhone12,3 26.0.1 (23A355)` | `0xfffffff0075f8620` | `0xfffffff009d3adc0` | `0xfffffff00a893090` | OLED панель `lcd,summit` (MIPI DSIM) |
| `com.apple.driver.AppleFAN53740` | `iPhone12,3 26.0.1 (23A355)` | `0xfffffff007342130` | `0xfffffff009178120` | `0xfffffff00a8a54d0` | Регулятор питания дисплейной шины |
| `com.apple.driver.AppleAcornDisplayPMU` | `iPhone12,3 26.0.1 (23A355)` | `0xfffffff0073143b0` | `0xfffffff0097dc8d0` | `0xfffffff00a8a3cb8` | OLED sub-PMU (`i2c3/display-pmu @ 0x2a`) + Touch TX boost rail |
| `com.apple.driver.AppleEmbeddedTouchEEPROM` | `iPhone12,3 26.0.1 (23A355)` | `0xfffffff00741ece0` | `0xfffffff0097a6bd0` | `0xfffffff00aa1bda8` | Калибровочный EEPROM тач-панели |
| `com.apple.driver.AppleCS35L27Amp` | `iPhone12,3 26.0.1 (23A355)` | `0xfffffff00711e160` | `0xfffffff008d21a90` | `0xfffffff00a8aeb18` | Усилители стереодинамиков Cirrus Logic CS35L27 |
| `com.apple.driver.AppleIDV` | `iPhone12,3 26.0.1 (23A355)` | `0xfffffff0075f16a0` | `0xfffffff0098c5040` | `0xfffffff00a8a3e20` | Драйвер вибропривода / индуктивного датчика |
| `com.apple.driver.AppleCS42L75Audio` | `iPhone11,2 18.7.12 (22H390)` | `0xfffffff007400ae0` | `0xfffffff00888d860` | `0xfffffff00aa27d20` | Основной аудиокодек Cirrus Logic CS42L75 (Callan) |
| `com.apple.driver.AppleEmbeddedAudioResourceManager` | `iPhone11,2 18.7.12 (22H390)` | `0xfffffff007309420` | `0xfffffff008d378e0` | `0xfffffff00a8a5380` | Менеджер аудиоресурсов для CS42L75 |
| `com.apple.driver.AppleHapticsSupportCallan` | `iPhone11,2 18.7.12 (22H390)` | `0xfffffff00732bf00` | `0xfffffff008c55580` | `0xfffffff00a893e90` | Поддержка Taptic Engine (Callan Haptics) |
| `com.apple.driver.AppleC26Charger` | `iPhone11,2 18.7.12 (22H390)` | `0xfffffff00741ac90` | `0xfffffff009d27940` | `0xfffffff00a8937d8` | Индуктивная зарядка Qi (`AppleC26Charger`) |
| `com.apple.driver.AppleIDBusCharger` | `iPhone11,2 18.7.12 (22H390)` | `0xfffffff007107520` | `0xfffffff0095318a0` | `0xfffffff00a8948b8` | Зарядка через шину `IOAccessoryIDBus` |
| `com.apple.driver.AppleSMCWirelessCharger` | `iPhone11,2 18.7.12 (22H390)` | `0xfffffff007103d90` | `0xfffffff008d96190` | `0xfffffff00a894a60` | Управление беспроводной зарядкой через SMC |
| `com.apple.driver.AppleAD5860` | `iPhone11,2 18.7.12 (22H390)` | `0xfffffff0071090b0` | `0xfffffff008825210` | `0xfffffff00a895b20` | Драйвер привода `AppleAD5860` |

---

## 2. Статические бинарные патчи ядра и кекстов (68 патчей в `scripts/relink_kexts.py`)

| offset | original | new | insn | reason |
|---|---|---|---|---|
| `0x170CFF0` (`0xfffffff008710ff0`) | `0x1A891521` | `0x52800041` | `` | PE_create_console: force kPETextMode (2) |
| `0x170C8F4` (`0xfffffff0087108f4`) | `0x97E5E3EF` | `0xD503201F` | `` | PE_init_iokit: skip vc_progress_initialize() mute |
| `0x170C5A8` (`0xfffffff0087105a8`) | `0x54000560` | `0x54000860` | `` | PE_initialize_console(kPEReleaseScreen=5): keep v_baseAddr & gc_buffer mapped |
| `0x170C5BC` (`0xfffffff0087105bc`) | `0x97E5E6C9` | `0x1400003E` | `b 0xfffffff0087106b4` | PE_initialize_console(kPEDisableScreen=7): keep vcputc active |
| `0x1086254` (`0xfffffff00808a254`) | `0xB902F11F` | `0xD503201F` | `` | initialize_screen: keep cons_ops_index=1 (vcputc) |
| `0x170C5D4` (`0xfffffff0087105d4`) | `0xB902F13F` | `0xD503201F` | `` | PE_initialize_console(kPEDisableScreen): keep cons_ops_index=1 |
| `0x1744820` (`0xfffffff008748820`) | `0xB902F11F` | `0xD503201F` | `` | console_init: keep cons_ops_index=1 (never divert to UART) |
| `0x1080B00` (`0xfffffff008084b00`) | `0xB94E0108` | `0x52800008` | `` | cnputc: read disableConsoleOutput as 0 |
| `0x1080CD8` (`0xfffffff008084cd8`) | `0xB94E02A8` | `0x52800008` | `` | cnputsusr: read disableConsoleOutput as 0 |
| `0x108104C` (`0xfffffff00808504c`) | `0xB94E0108` | `0x52800008` | `` | cnputcusr (paniclog_putc): read disableConsoleOutput as 0 |
| `0x1081050` (`0xfffffff008085050`) | `0x340000A8` | `0x90013B88` | `` | cnputcusr: adrp x8, 0xfffffff00a7f5000 (re-enable gc_enabled on panic after IOMFB) |
| `0x1081054` (`0xfffffff008085054`) | `0xA9437BFD` | `0x52800029` | `` | cnputcusr: mov w9, #1 |
| `0x1081058` (`0xfffffff008085058`) | `0xA9424FF4` | `0xB908B509` | `` | cnputcusr: str w9, [x8, #0x8b4] (gc_enabled = 1) |
| `0x108105C` (`0xfffffff00808505c`) | `0x910103FF` | `0x392B511F` | `` | cnputcusr: strb wzr, [x8, #0xad4] (clear pause) |
| `0x1081060` (`0xfffffff008085060`) | `0xD65F0FFF` | `0xD503201F` | `` | cnputcusr: nop -> render paniclog at IOMFB stride |
| `0x15E56A8` (`0xfffffff0085e96a8`) | `0x37000268` | `0xD503201F` | `` | _IOLog: always stream IOKit logs to console |
| `0x25A3A6C` (`0xfffffff0095a7a6c`) | `0xD0FEFE40` | `0x1400000C` | `b 0xfffffff0095a7a9c` | AppleSEPKeyStore::shouldUseSEP: return 1 only after sep-booted == kOSBooleanTrue |
| `0x2559508` (`0xfffffff00955d508`) | `0x92800001` | `0xD2A40001` | `` | AppleSEPCredentialManager wait 1 (AppleKeyStore): 536.9ms cap |
| `0x255978C` (`0xfffffff00955d78c`) | `0x92800001` | `0xD2A40001` | `` | AppleSEPCredentialManager wait 2 (Pearl/Mesa bio): 536.9ms cap |
| `0x255DDF4` (`0xfffffff009561df4`) | `0x92800001` | `0xD2A40001` | `` | AppleSEPCredentialManager wait 3 (non-scrd service): 536.9ms cap |
| `0x25606BC` (`0xfffffff0095646bc`) | `0x92800001` | `0xD2A40001` | `` | AppleSEPCredentialManager wait 4 (AppleKeyStore): 536.9ms cap |
| `0x257C21C` (`0xfffffff00958021c`) | `0x92800001` | `0xD2A40001` | `` | AppleSEPCredentialManager wait 5 (CoreAnalyticsHub): 536.9ms cap |
| `0x2581C20` (`0xfffffff009585c20`) | `0x92800001` | `0xD2A40001` | `` | AppleSEPCredentialManager wait 6 (AppleSEPManager): 536.9ms cap |
| `0x2588444` (`0xfffffff00958c444`) | `0x92800001` | `0xD2A40001` | `` | AppleSEPCredentialManager wait 8 (AppleSEPManager): 536.9ms cap |
| `0x2589A90` (`0xfffffff00958da90`) | `0x92800001` | `0xD2A40001` | `` | AppleSEPCredentialManager wait 10 (AppleCredentialManager): 536.9ms cap |
| `0x24F7EA4` (`0xfffffff0094fbea4`) | `0x3700048A` | `0x14000024` | `b 0xfffffff0094fbf34` | ApplePMGR::checkEnergy: bypass J211AP donor power-rail upper-bound panic |
| `0x15AC288` (`0xfffffff0085b0288`) | `0xB0FF57A0` | `0x1400001C` | `b 0xfffffff0085b02f8` | kmod_panic_dump: skip 225-line loaded kexts list at loc_fffffff0085b0288 |
| `0x27C4D9C` (`0xfffffff0097c8d9c`) | `0xAA0003E8` | `0x52800028` | `` | Port-Lightning::getVBUSDetect: fallback VBUS Present=1 |
| `0x2C2D1A0` (`0xfffffff009c311a0`) | `0xD503237F` | `0x52800020` | `` | IOAccessoryManager::isBootedFromRamDisk: mov w0, #1 (disable TRM without rd=md0) |
| `0x2C2D1A4` (`0xfffffff009c311a4`) | `0xD10143FF` | `0xD65F03C0` | `` | IOAccessoryManager::isBootedFromRamDisk: ret |
| `0x2C8A0F0` (`0xfffffff009c8e0f0`) | `0x370005C0` | `0xD503201F` | `` | IOAccessoryDock9Pin::handleAccessoryDetect: skip AIDBus PH InflowDisable under debug |
| `0x2C0D9AC` (`0xfffffff009c119ac`) | `0xF9457D01` | `0xF9457901` | `` | IOAccessoryManager::getUSBPower: derive AppleUSBCableDetect from IOAccessoryDetect (CON_DET) |
| `0x2C694EC` (`0xfffffff009c6d4ec`) | `0x34000380` | `0x34000395` | `` | AccessoryUSBConnectShim::publishResourcesGated: gate on VBUS_Present (w21) instead of AIDBus USB2 active |
| `0x2C69548` (`0xfffffff009c6d548`) | `0x540003C1` | `0x540002C1` | `` | AccessoryUSBConnectShim::publishResourcesGated: branch to 0xfffffff009c6d5a0 (USBDevice, GOT+0x8b8) instead of 0x590 (USBHost) |
| `0x1998640` (`0xfffffff00899c640`) | `0x34000520` | `0x14000036` | `b 0xfffffff00899c718` | IOWatchdog::init: unconditionally disable hardware/SMC/userspace WDT |
| `0x13B954C` (`0xfffffff0083bd54c`) | `0x97FFFCF1` | `0x52800020` | `` | bsd_init: mov w0, #1 to skip FSIOC_KERNEL_ROOTAUTH on unsealed NAND System |
| `0x13B8998` (`0xfffffff0083bc998`) | `0x1A9F17F4` | `0x52800034` | `` | rootvp_is_ramdisk (rd present): return 1 |
| `0x13B89A0` (`0xfffffff0083bc9a0`) | `0x52800014` | `0x52800034` | `` | rootvp_is_ramdisk (no rd boot-arg): return 1 |
| `0x33C3AE0` (`0xfffffff00a3c7ae0`) | `0x52800034` | `0x52800014` | `` | apfs is_root_hash_authentication_required_ios: return 0 for unsealed System |
| `0x33CDA68` (`0xfffffff00a3d1a68`) | `0x370000A8` | `0xD503201F` | `` | apfs_vfsops: allow unencrypted APFS_VOL_ROLE_DATA (-R d) mount |
| `0x33CC808` (`0xfffffff00a3d0808`) | `0x97FE8995` | `0x52800000` | `` | apfs_vfsop_mount: bypass apfs_iokit_mount_eligibility EPERM on System mountroot |
| `0x33CC858` (`0xfffffff00a3d0858`) | `0x340002B7` | `0x14000015` | `b 0xfffffff00a3d08ac` | apfs_vfsop_mount: route unsealed System mountroot directly to handle_live_fs_mount |
| `0x33CD3B8` (`0xfffffff00a3d13b8`) | `0x37700060` | `0xD503201F` | `` | apfs_mount_upgrade_checks: allow MNT_ROOTFS ro->rw upgrade without EPERM |
| `0x10F4C94` (`0xfffffff0080f8c94`) | `0x9418B892` | `0x52800000` | `` | mount_common: bypass mac_mount_check_remount Sandbox EPERM on MNT_ROOTFS |
| `0x10F47AC` (`0xfffffff0080f87ac`) | `0x37581069` | `0xD503201F` | `` | mount_common: bypass mnt_kern_flag 0x800 EPERM on ro->rw MNT_UPDATE |
| `0x33EBC38` (`0xfffffff00a3efc38`) | `0x54001BC1` | `0xD503201F` | `` | apfs DT_get_fstab_entries: tolerate missing optional volume role without ENOENT |
| `0x167E570` (`0xfffffff008682570`) | `0x14000089` | `0x14000004` | `b 0xfffffff008682580` | IONVRAMCHRPHandler.cpp:440: bypass header adler mismatch panic (1) |
| `0x167E57C` (`0xfffffff00868257c`) | `0x540010C1` | `0xD503201F` | `` | IONVRAMCHRPHandler.cpp:440: bypass header adler mismatch panic (2) |
| `0x167E790` (`0xfffffff008682790`) | `0x54FFEF80` | `0x17FFFF7C` | `b 0xfffffff008682580` | IONVRAMCHRPHandler.cpp:440: bypass header adler mismatch panic (3) |
| `0x167483C` (`0xfffffff00867883c`) | `0xD503237F` | `0xD65F03C0` | `` | PE_display_icon: ret so panic dialog/red screen never paints over vcputc text |
| `0x0F54EFC` (`0xfffffff007f58efc`) | `0x35000308` | `0x14000018` | `b 0xfffffff007f58f5c` | handle_debugger_trap: unconditionally halt in wfe spin (0xfffffff007f58f5c) instead of PEHaltRestart |
| `0x0F54AAC` (`0xfffffff007f58aac`) | `0x35000188` | `0x1400000C` | `b 0xfffffff007f58adc` | handle_debugger_trap nested panic 1: halt in wfe spin instead of reset |
| `0x0F54AC0` (`0xfffffff007f58ac0`) | `0x35000168` | `0x1400000B` | `b 0xfffffff007f58aec` | handle_debugger_trap nested panic 2: halt in wfe spin instead of reset |
| `0x0F54AD0` (`0xfffffff007f58ad0`) | `0x941C804A` | `0x14000003` | `b 0xfffffff007f58adc` | handle_debugger_trap nested panic 3: halt in wfe spin instead of PEHaltRestart |
| `0x0F55000` (`0xfffffff007f59000`) | `0xD503237F` | `0x17FFFFFD` | `b 0xfffffff007f58ff4` | panic_reset_cpu: branch directly to 0xfffffff007f58ff4 wfe loop |
| `0x1FC2350` (`0xfffffff008fc6350`) | `0x9405E633` | `0xD503201F` | `` | AppleHIDTransportBootloader::loadImageGated: nop clearImage() |
| `0x27D8E28` (`0xfffffff0097dce28`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 seq_cfg (Reg 0x20) |
| `0x27D8EB8` (`0xfffffff0097dceb8`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 seq_ena (Reg 0x21) |
| `0x27D8F48` (`0xfffffff0097dcf48`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 seq_trg (Reg 0x22 = 0x04) |
| `0x27D8FD8` (`0xfffffff0097dcfd8`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 vc_seq (Reg 0x23) |
| `0x27D9068` (`0xfffffff0097dd068`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 va_seq (Reg 0x24) |
| `0x27D90F8` (`0xfffffff0097dd0f8`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 vn_seq (Reg 0x25) |
| `0x27D9188` (`0xfffffff0097dd188`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 vp_seq (Reg 0x26) |
| `0x27D9214` (`0xfffffff0097dd214`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 vh_seq (Reg 0x27) |
| `0x27D92A4` (`0xfffffff0097dd2a4`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 bst_cfg (Reg 0x2c) |
| `0x27D9334` (`0xfffffff0097dd334`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 cp23_cfg (Reg 0x2d) |
| `0x27D93C4` (`0xfffffff0097dd3c4`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 cp1_cfg (Reg 0x2e) |
| `0x27D9454` (`0xfffffff0097dd454`) | `0x12000108` | `0xD503201F` | `` | AppleAcornDisplayPMU::configureFromDT: preserve full uint8 enable (Reg 0x05 = 0x09) |

---

## 3. Точки перехвата (Callsite Hooks -> Трамплины `0xfffffff00a543000`, 27 инструкций)

| offset | original | new | insn | reason |
|---|---|---|---|---|
| `0x170CBC4` (`0xfffffff008710bc4`) | `0x97FFFCEF` | `0x9478C92A` | `bl 0xfffffff00a54306c` | PE_init_platform -> pe_hook_wrapper (/chosen/xnu-boot-args -> Boot_Args->CommandLine) |
| `0x16D15BC` (`0xfffffff0086d55bc`) | `0xD73F0911` | `0x9479B6B1` | `bl 0xfffffff00a543080` | IOFindBSDRoot -> choose_root_matching (/chosen/boot-manifest-hash + /chosen/xnu-root-matching) |
| `0x166EA6C` (`0xfffffff008672a6c`) | `0xAA0103E0` | `0x947B41C5` | `bl 0xfffffff00a543180` | IOPlatformExpert::setConsoleInfo[0] -> set_console_info_hook (mute gc_enabled=0 only on w2==5 kPEReleaseScreen) |
| `0x166EA70` (`0xfffffff008672a70`) | `0xAA0203E1` | `0xD503201F` | `` | IOPlatformExpert::setConsoleInfo[1] -> nop |
| `0x166EA74` (`0xfffffff008672a74`) | `0x940276C0` | `0xD503201F` | `` | IOPlatformExpert::setConsoleInfo[2] -> nop |
| `0x1E43E10` (`0xfffffff008e47e10`) | `0xB4000221` | `0x945BECE4` | `bl 0xfffffff00a5431a0` | AppleFirmwareUpdateKext::firmwareExecutionCallback[0] -> afu_get_fud_slice (IM4P fallback) |
| `0x1E43E14` (`0xfffffff008e47e14`) | `0x35000214` | `0xD503201F` | `` | AppleFirmwareUpdateKext::firmwareExecutionCallback[1] -> nop |
| `0x1E43E18` (`0xfffffff008e47e18`) | `0xAA0103E0` | `0xD503201F` | `` | AppleFirmwareUpdateKext::firmwareExecutionCallback[2] -> nop |
| `0x1E43E1C` (`0xfffffff008e47e1c`) | `0x940B3165` | `0xD503201F` | `` | AppleFirmwareUpdateKext::firmwareExecutionCallback[3] -> nop |
| `0x2045DE0` (`0xfffffff009049de0`) | `0xD73F0911` | `0x9453E502` | `bl 0xfffffff00a5431e8` | AppleHIDTransportBootloaderHBPP::cacheProviderConfig -> aht_get_mt_personality (publish D321AP C1R1FC0,3) |
| `0x213C724` (`0xfffffff009140724`) | `0x52800034` | `0x94500B13` | `bl 0xfffffff00a543370` | AIDImageDownloader::init -> aid_try_preload_mtfw (preload XS26MTFW XML via OSUnserializeXML) |
| `0x259E81C` (`0xfffffff0095a281c`) | `0x90000010` | `0x143E822D` | `b 0xfffffff00a5430d0` | AppleSEPKeyStore::get_device_state -> sks_get_devstate_nosep (no-SEP / pre-seputil unlocked DER synthesizer) |
| `0x259E854` (`0xfffffff0095a2854`) | `0x350004E0` | `0x143E834A` | `b 0xfffffff00a54357c` | AppleSEPKeyStore::get_device_state (+0x38) -> sks_check_sep_rc (unencrypted Data26 BPR fallback) |
| `0x2581B2C` (`0xfffffff009585b2c`) | `0xD503237F` | `0x143EF6C1` | `b 0xfffffff00a543630` | AppleSEPCredentialManager::isSEPAvailable -> is_sep_ready (gated on live sep-booted) |
| `0x2581BE8` (`0xfffffff009585be8`) | `0x52800020` | `0x143EF692` | `b 0xfffffff00a543630` | AppleSEPCredentialManager::shouldUseSEP -> is_sep_ready (gated on live sep-booted) |
| `0x2581C48` (`0xfffffff009585c48`) | `0x92800001` | `0x943EF656` | `bl 0xfffffff00a5435a0` | AppleSEPCredentialManager scrd wait 1 -> scm_set_timeout (67.1 ms pre-SEP / 68.7 s post-SEP) |
| `0x25884C0` (`0xfffffff00958c4c0`) | `0x92800001` | `0x943EDC38` | `bl 0xfffffff00a5435a0` | AppleSEPCredentialManager scrd wait 2 -> scm_set_timeout (67.1 ms pre-SEP / 68.7 s post-SEP) |
| `0x2597170` (`0xfffffff00959b170`) | `0x92800001` | `0x943EA10C` | `bl 0xfffffff00a5435a0` | AppleSEPGenericTransfer wait 1 -> scm_set_timeout (67.1 ms pre-SEP / 68.7 s post-SEP) |
| `0x25972C0` (`0xfffffff00959b2c0`) | `0x92800001` | `0x943EA0B8` | `bl 0xfffffff00a5435a0` | AppleSEPGenericTransfer wait 2 -> scm_set_timeout (67.1 ms pre-SEP / 68.7 s post-SEP) |
| `0x25EA010` (`0xfffffff0095ee010`) | `0x9400401D` | `0x943D5541` | `bl 0xfffffff00a543514` | AppleSEPManager xART endpoint wait 1 -> sep_wait_ep_084 (50 ms pre-SEP / 45 s post-SEP) |
| `0x25EA1D0` (`0xfffffff0095ee1d0`) | `0x94003FAD` | `0x943D54D1` | `bl 0xfffffff00a543514` | AppleSEPManager xART endpoint wait 2 -> sep_wait_ep_084 (50 ms pre-SEP / 45 s post-SEP) |
| `0x25EAA20` (`0xfffffff0095eea20`) | `0x94003DC1` | `0x943D52CA` | `bl 0xfffffff00a543548` | AppleSEPManager xART endpoint wait 3 -> sep_wait_ep_124 (50 ms pre-SEP / 45 s post-SEP) |
| `0x25E7678` (`0xfffffff0095eb678`) | `0x94005FE1` | `0x943D5FDA` | `bl 0xfffffff00a5435e0` | AppleSEPFirmware::_setupSepFirmwareMemoryRegion -> sep_alloc_sepfw_mem (8 MiB 0x03 scatter-gather fallback) |
| `0x25E7684` (`0xfffffff0095eb684`) | `0x94006013` | `0x943D5FE1` | `bl 0xfffffff00a543608` | AppleSEPFirmware::_setupSepFirmwareMemoryRegion -> sep_map_sepfw_mem (IOBufferMemoryDescriptor -> map(0)) |
| `0x25FA68C` (`0xfffffff0095fe68c`) | `0xD2800000` | `0x943D13ED` | `bl 0xfffffff00a543640` | AppleSEPManager::_sepBooted -> mark_sep_booted (sets sep_state_va = 1 after sep-booted = true) |
| `0x25E6FFC` (`0xfffffff0095eaffc`) | `0x940001EE` | `0x943D6199` | `bl 0xfffffff00a543660` | AppleSEPFirmware::initWithMemory -> sep_copyin_hook (live-SNON XS26SEPI override from [this+0xa8] RAMDisk) |
| `0x3372644` (`0xfffffff00a376644`) | `0x97FF9800` | `0x940732B1` | `bl 0xfffffff00a543108` | AppleAPFSContainerScheme::probe -> skip_ios16_apfs_container (isolate /dev/disk0s1 unless rd=md0) |

---

## 4. Таблица `arm64e` трамплинов (`0xfffffff00a543000`, `foff 0x0353F000`, `548` инструкций)

Полный исходный код генерации трамплинов находится в `scripts/relink_kexts.py` (индексы `0..547` + строковый/SHA-384 блок данных `data_base_va = 0xfffffff00a543890`).

| offset | original | new | insn | reason |
|---|---|---|---|---|
| `0x353F000` (`0xfffffff00a543000`, idx `0`) | `0x00000000` | `0xA9BD7BFD` | `` | **`apply_xnu_boot_args`** — Reads `/chosen/xnu-boot-args` via `SecureDTGetProperty` and copies into `PE_state.bootArgs->CommandLine` (`+0x6c`) |
| `0x353F06C` (`0xfffffff00a54306c`, idx `27`) | `0x00000000` | `0xA9BF7BFD` | `` | **`pe_hook_wrapper`** — Calls `apply_xnu_boot_args`, then tail-calls `PE_init_cpus` (`0xfffffff00870ff80`) |
| `0x353F080` (`0xfffffff00a543080`, idx `32`) | `0x00000000` | `0xA9BD5BF5` | `` | **`choose_root_matching`** — Publishes `/chosen/boot-manifest-hash` and selects `/chosen/xnu-root-matching` (fallback `/chosen/root-matching`) via PAC `BLRAA` (`0x37a5`) |
| `0x353F0D0` (`0xfffffff00a5430d0`, idx `52`) | `0x00000000` | `0xAA1803E0` | `` | **`sks_get_devstate_nosep`** — Synthesizes ASN.1 DER `aks_device_state_t` (`ss=0x4` unlocked, `sls=0x3` disabled, `mua=10`) when `shouldUseSEP() == 0` |
| `0x353F108` (`0xfffffff00a543108`, idx `66`) | `0x00000000` | `0xF9405409` | `` | **`skip_ios16_apfs_container`** — Checks `IOMedia::getSize()` (`[x0+0xa8] == 0x274c000000`) and branches to `skip_ios16_check_rd` |
| `0x353F130` (`0xfffffff00a543130`, idx `76`) | `0x00000000` | `0xB4000240` | `` | **`set_chosen_bmh`** — Writes 48-byte SHA-384(`manifest_live.im4m`) to `IODeviceTree:/chosen` `boot-manifest-hash` via PAC `setProperty` (`vtable+0xe8`, `0x1d35`) |
| `0x353F180` (`0xfffffff00a543180`, idx `96`) | `0x00000000` | `0x7100145F` | `` | **`set_console_info_hook`** — Clears `gc_enabled = 0` (`0xfffffff00a7f58b4`) only when `w2 == 5` (`kPEReleaseScreen`), then tail-calls `PE_initialize_console` |
| `0x353F1A0` (`0xfffffff00a5431a0`, idx `104`) | `0x00000000` | `0x35000094` | `` | **`afu_get_fud_slice`** — Extracts unwrapped IM4P payload slice (`decode_ctx + 0x80`) in `AppleFirmwareUpdateKext::firmwareExecutionCallback` when `AppleImage4` rejects board mismatch |
| `0x353F1E8` (`0xfffffff00a5431e8`, idx `122`) | `0x00000000` | `0xD10143FF` | `` | **`aht_get_mt_personality`** — Publishes retail `D321AP` `"C1R1FC0,3\0"` (`10` B `OSData`) on `/arm-io/spi1/multi-touch` and `OSString("C1R1FC0,3")` on `AppleHIDTransportBootloaderHBPP` |
| `0x353F370` (`0xfffffff00a543370`, idx `220`) | `0x00000000` | `0x528CCEE8` | `` | **`aid_try_preload_mtfw`** — When `imageTag == 'mtfw'`, maps `/chosen/memory-map` `RAMDisk` (`XS26MTFW`), unserializes `D321_Multitouch.im4p` via `OSUnserializeXML` into `[this+0x158]`, returns `w20=0` |
| `0x353F470` (`0xfffffff00a543470`, idx `284`) | `0x00000000` | `0xF0FEAC8B` | `` | **`skip_ios16_check_rd`** — Allows read-only attachment of `/dev/disk0s1` when `CommandLine` starts with `"rd=m"` (`--diag`), otherwise returns `w0=1` (ignore) in Dual-Boot |
| `0x353F498` (`0xfffffff00a543498`, idx `294`) | `0x00000000` | `0xA9BD7BFD` | `` | **`is_sep_enabled_dt`** — Early DeviceTree helper checking `/chosen/sepfw-load-at-boot` |
| `0x353F514` (`0xfffffff00a543514`, idx `325`) | `0x00000000` | `0xA9BE53F3` | `` | **`sep_wait_ep_084`** — Dynamic `AppleSEPManager` `xars` wait (`50 ms` pre-`sep-booted` vs `45000 ms` post-`sep-booted`) -> `0xfffffff0095fe084` |
| `0x353F548` (`0xfffffff00a543548`, idx `338`) | `0x00000000` | `0xA9BE53F3` | `` | **`sep_wait_ep_124`** — Dynamic `AppleSEPManager` `xars` wait (`50 ms` pre-`sep-booted` vs `45000 ms` post-`sep-booted`) -> `0xfffffff0095fe124` |
| `0x353F57C` (`0xfffffff00a54357c`, idx `351`) | `0x00000000` | `0x35000040` | `` | **`sks_check_sep_rc`** — Falls back to unlocked DER `aks_device_state_t` if `sepi` returns non-zero on unencrypted `Data26` |
| `0x353F5A0` (`0xfffffff00a5435a0`, idx `360`) | `0x00000000` | `0xA9BE53F3` | `` | **`scm_set_timeout`** — Dynamic `scrd` / `AppleSEPGenericTransfer` timeout (`67.11 ms` pre-`sep-booted` vs `68.72 s` post-`sep-booted`) |
| `0x353F5E0` (`0xfffffff00a5435e0`, idx `376`) | `0x00000000` | `0xA9BF7BFD` | `` | **`sep_alloc_sepfw_mem`** — Allocates `8 MiB` `16 KiB`-aligned scatter-gather `IOBufferMemoryDescriptor` (`options=0x03`) when `/chosen/memory-map` lacks `SEPFW` |
| `0x353F608` (`0xfffffff00a543608`, idx `386`) | `0x00000000` | `0xF9400010` | `` | **`sep_map_sepfw_mem`** — Maps `IOBufferMemoryDescriptor` (`vtable+0x10 == 0xfffffff007ad3bd8+slide`) via `IOMemoryDescriptor::map(0)` instead of `kIOMapStatic` |
| `0x353F630` (`0xfffffff00a543630`, idx `396`) | `0x00000000` | `0xB0001B08` | `` | **`is_sep_ready`** — Loads KASLR-invariant `sep_state_va` (`0` before `AppleSEPManager::_sepBooted`, `1` after) |
| `0x353F640` (`0xfffffff00a543640`, idx `400`) | `0x00000000` | `0xB0001B08` | `` | **`mark_sep_booted`** — Sets `sep_state_va = 1` right after `AppleSEPManager::_sepBooted` sets `"sep-booted" = kOSBooleanTrue` |
| `0x353F660` (`0xfffffff00a543660`, idx `408`) | `0x00000000` | `0xD10183FF` | `` | **`sep_copyin_hook`** — Reads live IOKit `[this+0xa8]->getProperty("RAMDisk")`, locates 16B-aligned `XS26SEPI`, copies live-`SNON` `sep-firmware_live.img4` 8B-at-a-time into `_sep_firmware_map`, logs via `IOLog` |

---

## 5. Патчи гибридного DeviceTree (`scripts/build_dtree.py`)

База: `devicetrees/xs_18_7_12_d321ap.raw` (`iPhone11,2` `18.7.12`) с сохранением всех аппаратных `AAPL,phandle` платы `D321AP`:

- **Узлы схемы Darwin 25 (из `mini5_26_0_1_j211ap.raw` с перенумерацией `AAPL,phandle`):** `chosen.darwinos-userspace-reboot`, `chosen.image4-cert-type`, `/filesystems/fstab-ephemeral-devrecov-data`, `/osenvironments/device-recovery-environment`, `/osenvironments/trusted-darwinos-environment/set-userspace-reboot-rem`.

- **Свойства ядра и Dual-Boot томов (`/chosen` и `/filesystems/fstab`):**

  - `/chosen/xnu-boot-args`: инжектирует аргументы ядра (`-v debug=0x10a disable_display_underrun_panic=1 ... launchd_unsecure_cache=1 ignition_force_dylib_root=rootfs`) в обход заблокированного NVRAM Stage-2 `iBEC` (без выполнения `saveenv`).

  - `/chosen/xnu-root-matching`: плоский словарь `IOProviderClass = AppleAPFSVolume` (`RoleValue = 1`, `FullName = "System"`, `Size = 87220137984`) для монтирования `System` из `Container26` (`/dev/disk0s2`).

  - `/filesystems/fstab`: 1:1 соответствие ролям томов `Container26` (`xart-vol` `0x0100` `rw`, `system-vol` `0x0001` `ro`, `preboot-vol` `0x0010` `ro`, `data-vol` `0x0040` `rw`, `update-vol` `0x0002` `rw`, `hardware-vol` `0x0140` `rw`).

  - `/product/boot-ios-diagnostics = 1` (при пустом `/chosen/osenvironment`): заставляет `keybagd --init` и `usermanagerd` пропускать раннюю инициализацию OTI/keybag при нешифрованном `Data26` вместо записи `auto-boot=false` и `reboot(0)`, при этом `launchd` штатно запускает `SpringBoard.app` и `logd`.

  - `/device-tree/arm-io/sgx`: удалён донорский 3-гигабайтный лимит `product-dram` от `J211AP`, чтобы A12 `G11P` использовал все 4 ГБ LPDDR4X на `D321AP`.

  - `/device-tree/arm-io/isp`, `dart-isp`, `pearl-sep`: переведены в `disabled,*`, чтобы `fud` не загружал `18.7.12` `ISP.img4` в Darwin 25 `AppleH10CamIn`.

  - В режиме `--no-sep` (`--dualboot`): `chosen.sepfw-load-at-boot = 0`, `/filesystems/DoNotUseSEP = 1`, удалён `defaults.content-protect`; в режиме `--sep-unencrypted-data` (`--dualboot-sep`): `chosen.sepfw-load-at-boot = 1` (активирует `seputil`), но сохранён `/filesystems/DoNotUseSEP = 1` для монтирования нешифрованного `Data26`.


---

## 6. Патчи Userland / `Cryptex1,SystemOS` / `DriverKit` (`update_gpu_cryptex_usb.py`, `sync_system26_usb.py`)

1. **Гибридный A12 `G11P` `Cryptex1,SystemOS` (`/System/Cryptexes/OS`):** берётся из `iPad11,2` `26.0.1` (`23A355`, `043-93415-010.dmg.aea`), где внутри `dyld_shared_cache_arm64e` присутствует `/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12` и `applegpu_g11p` (`0x01000013 / 0x72`) срез в `QuartzCore.framework/default.metallib`, поверх которого накладываются 5 `@3x` `.car` каталогов (`WebKit`, `SafariServices`, `MobileSafari`, `AuthenticationServices`, `PasswordManagerUI`) от `iPhone12,3` `26.0.1`.

2. **Синхронизация `QuartzCore.metallib` и очистка A13 `G12P` бинарных шейдер-архивов на `System26`:** копируется `6.60 MB` `G11P` `QuartzCore.framework/default.metallib` на `RootFS` и удаляются 35 thin `MH_GPU_BINARY` (`0x01000013 / 0xd2`) файлов от A13, чтобы все системные фреймворки (`RenderBox`, `CoreImage`, `IconRendering`, `SiriUICore`, `CoreRE`) использовали `AIR64` + `MTLCompilerService` под `G11P`.

3. **`DriverKit` DSC + `BCM4377` Wi-Fi/BT:** устанавливается `/System/DriverKit/System/Library/dyld/dyld_shared_cache_arm64e` (`22.2 MB`) на `RootFS` и проверенные по таблицам `IOFileValidation` прошивки `C-4377__s-B2` (`aladdink.trx` `16.20.382`) + `PlatformConfig/iOS/{aladdink,geniek}-PlatformConfig.plist` + `BCM4377B2` Bluetooth.

4. **Компилированный кэш `/System/Library/xpc/launchd.plist`:** регистрируется USB-диагностический демон `com.xs26.diag` (`/usr/sbin/xs26_diag`, `usbmuxd:2222`) и удаляется `com.apple.biometrickitd.pearl.plist` (чтобы `SpringBoard` не блокировался в `BKDevice::identities` без `libBKDM2.dylib` в A12 DSC) плюс 20 демонов `Watch/Nano/Companion/SensorKit/Fusion`, чьи приватные фреймворки отсутствуют в iPad A12 DSC.

5. **Unified `ver=2` Static TrustCache (`build/trustcache_26_full_dualboot.img4`, `4,111` CDHash, `caps=0x7`):** объединяет записи `iPhone12,3` `RootFS` + `Cryptex1,SystemOS` (включая все 79 субкэшей DSC) + `Cryptex1,AppOS` + `iPad11,2` A12 userland + restore ramdisk + `/usr/sbin/xs26_diag` с сохранением оригинальных `constraintCategory` (`cat=2` для `/sbin/launchd` и `/usr/lib/dyld`).

