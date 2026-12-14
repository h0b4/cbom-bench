"""Recognition of the same hash across two Python libraries."""

ID = "python-hash-libraries-v1"
ROLES = ("uses",)
VOCABULARY = ("md5", "sha1", "sha256", "sha384", "sha512")
TITLE = "Hash calls across Python libraries"
QUESTION = "Does a scanner recognise the same hash through hashlib and PyCA cryptography?"
