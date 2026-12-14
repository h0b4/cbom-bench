import unittest

from cbom_bench.vocabulary import identify

LIBRARIES = ("md5", "sha1", "sha256", "sha384", "sha512")
DEFAULT = LIBRARIES[2:]


class Vocabulary(unittest.TestCase):
    def test_spellings(self):
        for algorithm, names in {
            "md5": ("MD5", "mD-5", "md_5", "MD 5"),
            "sha1": ("SHA-1", "sha1", "Sha_1", "sha 1"),
            "sha256": ("SHA-256", "sha256", "sHa_256", " SHA 256 "),
            "sha384": ("SHA-384", "sha384"),
            "sha512": ("SHA-512", "sha512"),
            "sha224": ("SHA-224", "SHA224"),
            "sha512_224": ("SHA-512/224", "sha512_224", "SHA512-224"),
            "sha512_256": ("SHA-512/256", "SHA512_256", "SHA512 256"),
        }.items():
            for name in names:
                with self.subTest(name=name):
                    self.assertEqual(identify(name, (algorithm,)), algorithm)
                    expected = algorithm if algorithm in DEFAULT else None
                    self.assertEqual(identify(name, DEFAULT), expected)

    def test_outside_scope(self):
        for name in (
            "SHA-224", "SHA-512/224", "SHA-512/256", "sha512_256", "SHA3-256",
            "SHA-3", "SHAKE128", "MD4", "AES-256", "RSA", "HMAC-SHA-256",
        ):
            with self.subTest(name=name):
                self.assertIsNone(identify(name, LIBRARIES))
        self.assertIsNone(identify("SHA-2", ("sha1", "md5")))
        self.assertIsNone(identify("SHA", ("md5",)))
        self.assertIsNone(identify("SHA-999", ("md5",)))
        self.assertIsNone(identify("MD", DEFAULT))

    def test_unresolved_families(self):
        for name, scope in (
            ("SHA-2", DEFAULT), ("sha", ("sha1",)), ("SHA_2", ("sha224",)),
            ("SHA 2", ("sha512_256",)), ("MD", ("md5",)),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "^unresolved "):
                identify(name, scope)

    def test_suspicious_spellings(self):
        for name in ("SHA-25X", "SHA-512/128", "SHA.256", "SHA-999", "MD5sum", "", None):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "^unrecognised "):
                identify(name, LIBRARIES)


if __name__ == "__main__":
    unittest.main()
