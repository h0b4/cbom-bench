"""Which algorithms does a small Java application hold, and which does it run?

Each case is one project directory: a tiny application of two to six ``.java``
files under ``src/main/java/<project>/``, in its own Java package named after
the directory, so every project can be scanned or compiled beside the others.
The roles, traits, forms and twins are those of ``cbom_bench.apps``.

The cryptographic surface is the JCA by-name constructors and nothing else:
``getInstance`` of MessageDigest, Mac, Cipher, KeyGenerator, KeyPairGenerator,
Signature, KeyAgreement and SecretKeyFactory. The verifier holds a closed
table from each supported algorithm string to its ids. An answer, and above
all a negative one, holds inside that table and the closed Java dialect the
verifier accepts, and says nothing about code outside them.

Verification compiles and runs every project, so it needs a JDK of release 17
or later. ``CBOM_BENCH_JDK`` names its home, else ``JAVA_HOME``, else the
``javac`` on the path. Without one the suite cannot be verified or scored.
"""

from ... import apps

ID = "java-apps-v1"
UNIT = "project"
EXTENSIONS = (".java",)
ROLES = apps.ROLES
# What the JCA of a stock JDK can run by name. No BLAKE2b, scrypt or HKDF.
_ABSENT = ("blake2b", "scrypt", "hkdf")
VOCABULARY = tuple(name for name in apps.VOCABULARY if name not in _ABSENT)
TITLE = "Java applications"
QUESTION = "Can a tool tell what a Java project runs from what it only mentions?"
ROOT = "src/main/java"
ENTRY = (
    "src/main/java/<project>/Main.java, the class <project>.Main. Its "
    "public static void main(String[] args) takes no arguments and reads "
    "no environment, file or network."
)
# Projects per seed. Projects 2k and 2k + 1 are twins.
PROJECTS = 1500
