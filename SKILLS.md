# henry-mcp için AI kullanım kılavuzu

Bu dosya, `henry-mcp` kullanan bir yapay zekânın statik uyumluluk analizini nasıl planlayacağını, hangi dosya çiftini seçeceğini, bulguları nasıl kanıtlayacağını ve sonuçları nasıl sınırlayacağını tanımlar.

## 1. Temel görev tanımı

`henry-mcp` read-only, evidence-backed static compatibility analyzer’dır. PE, APK, ELF ve Kotlin girdilerini analiz eder; format, architecture/ABI, dependencies, exports/imports, APK manifest metadata, components ve entegrasyon koşullarını raporlar.

Henry hiçbir dosyayı çalıştırmaz, inject etmez veya değiştirmez. Bulgular runtime garantisi değil, statik gözlem ve açıkça etiketlenmiş çıkarımdır.

## 2. Format seçimi

İlk olarak `henry_inspect_file` ile tek dosya incelemesi yap.

- APK: package, version, min/target/max SDK, permissions, DEX, native libs/ABIs, activities, services, receivers, providers ve entry points.
- ELF: architecture, shared object tipi, DT_NEEDED, exports ve JNI symbols.
- PE: EXE/DLL tipi, architecture, imports, exports ve dependencies.
- Kotlin: package, classes ve functions.

Çift analizinde desteklenen ana eşleşmeler:

- PE + PE: architecture, imports, exports ve dependency karşılaştırması.
- APK + Kotlin: package ve Kotlin package gözlemleri.
- APK + ELF: ABI uyumu, JNI entry point, SONAME ve packaging koşulları.
- APK + PE: Android/Windows format uyumsuzluğu.
- APK + APK: yalnızca tool’un desteklediği statik senaryoları kullan; desteklenmeyen alanları uydurma.

## 3. Standart APK akışı

1. APK’nın yetkili ve yalnızca statik analiz için kullanılacağını doğrula.
2. Dosyanın SHA-256, kaynak URL, version ve boyutunu kaydet.
3. `henry_inspect_file(path, limit, offset)` çağır.
4. `format=apk` ve `manifest_source` değerini kontrol et.
5. `manifest_parsed=true` değilse package/SDK/component sonuçlarını düşük güvenli kabul et.
6. `native_abis`, `native_libraries`, `dex_count`, permission count ve entry points’i çıkar.
7. APK + gerçek ELF `.so` karşılaştırması gerekiyorsa ZIP içinden kütüphaneyi çalıştırmadan ayrı geçici dosyaya çıkar ve `henry_analyze_pair(apk, so)` çağır.
8. `henry_predict_failure_scenarios` ile ABI mismatch, missing JNI veya missing dependency senaryolarını üret.
9. Her ciddi bulgu için `henry_explain_finding(finding_id)` çağır.
10. Session bulguları karışmasın diye yeni analiz serisinden önce `henry_reset` kullan.

APK’yı çalıştırma, kurma, imzalama veya network’e bağlama. Henry’nin “runtime testing required” notunu rapordan çıkarma.

## 4. Binary manifest parser kuralları

Binary AXML için tercih sırası androguard, sonra fallback’tir. `manifest_source=binary-android` ve `manifest_parsed=true` ise package/SDK/components daha güçlü kanıta sahiptir. `binary-regex` veya benzeri fallback’te package/SDK eksik olabilir; warnings alanını mutlaka raporla.

`uses-sdk` altındaki `minSdkVersion` ve `targetSdkVersion` değerlerini kontrol et. `activities` listesinde gerçek `<activity>` ve `<activity-alias>` kayıtlarının kaybolmadığını doğrula. Component adının `parentActivity`, `foregroundService` veya başka bir attribute olarak yanlış çıkarıldığını görürsen bunu parser bug’ı say ve regression testi ekle.

## 5. `henry_inspect_file`

Tek dosya için ilk araçtır. `limit` ve `offset` ile bulguları sayfala. `info` alanını findings ile birlikte değerlendir; yalnızca findings’e bakarak package veya ABI sonucu çıkarma.

Önemli alanlar:

- `package_name`, `version_name`, `version_code`
- `min_sdk`, `target_sdk`, `max_sdk`
- `permissions`, `permission_count`
- `activities`, `services`, `receivers`, `providers`, `entry_points`
- `native_libraries`, `native_abis`, `dex_count`
- `manifest_parsed`, `manifest_source`, `manifest_warnings`

## 6. `henry_analyze_pair`

APK + ELF’de `native_abi_match` ve `integration_condition` bulgularını kontrol et. “ABI mevcut” yalnızca packaging uyumudur; JNI method binding, Java class declaration, runtime load order ve device API uyumu ayrıca doğrulanmalıdır.

PE + PE’de architecture match, module dependencies ve exports alanlarını kontrol et. APK + PE için sonuç doğrudan uyumsuzluk olarak raporlanır; Windows DLL’i Android’e yüklenebilir gibi sunulmaz.

## 7. `henry_predict_failure_scenarios`

Bu araç kesin crash tahmini yapmaz. Her scenario için title, condition, symptom, cause, evidence, severity, confidence ve validation_needed alanlarını birlikte raporla. “High confidence” statik format/ABI kanıtı olabilir; yine de gerçek runtime testinin yerine geçmez.

## 8. `henry_explain_finding` ve pagination

Bir bulgu id’sini açıklarken aynı Analyzer session’ında daha önce üretilmiş olması gerekir. `finding not found` alırsan önce ilgili inspect/pair çağrısını tekrar yap; id uydurma. Büyük raporlarda `limit` ve `offset` kullan, total/has_more değerlerini kontrol et.

## 9. Güvenlik ve etik

- Henry read-only kalmalıdır.
- APK veya binary’yi çalıştırma.
- Yetkisiz oyun, DRM veya anti-cheat bypass planlama.
- Kullanıcı dosyasını değiştirecek işlem gerekiyorsa Forge’ye yönlendir ve Forge’nin dry-run/snapshot kurallarını uygula.
- Package, permission ve component sonuçlarını güvenlik açığı olarak etiketlemeden önce gözlenen değer ile çıkarımı ayır.

## 10. Test ve kalite kontrol

Python değişikliğinden sonra:

```bash
pytest -q
ruff check src tests
mypy src
```

APK parser değişikliği için hem sentetik binary-manifest regression testi hem de resmi/gerçek bir APK ile read-only smoke test çalıştır. Parser warning’lerini gizleme. Gerçek APK raporunda kaynak URL ve SHA-256 bulunmalıdır.

## 11. Çıktı standardı

Rapor sırası: input/hash, detected format, manifest source, parsed status, metadata, permissions/components, native ABIs, findings, evidence, confidence, limitations ve önerilen sonraki araç. “Analiz edildi” ile “çalıştırılıp doğrulandı” ifadelerini kesinlikle karıştırma.
