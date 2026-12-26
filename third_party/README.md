# mldsa-native 2.1.0

Unchanged C sources from https://github.com/pq-code-package/mldsa-native
(tag v2.1.0, commit c9999d77599a9f0f0281ad745ad59a83f177b22c,
source archive SHA-256 6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f).

Only the `mldsa/` folder is kept. The assembly back ends for other processors
were left out because this project uses the portable C code.
Level 2 of the bootloader adds a small patch at build time, on a copy:
see `boot/level2.patch`. The files here are never edited.
