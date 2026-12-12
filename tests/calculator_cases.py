import subprocess


CALCULATOR_CASES = (
    ("8 3 - 2 *\n", (0, "10\n", "")),
    ("5 5 -\n", (0, "0\n", "")),
    ("3 8 -\n", (0, "-5\n", "")),
    ("-3\t8\n+ 2 *\n", (0, "10\n", "")),
    ("4 +\n", (1, "", "missing operand\n")),
    ("2 x\n", (1, "", "invalid token\n")),
    ("2 3\n", (1, "", "expected one result\n")),
    ("2147483647 1 +\n", (1, "", "integer overflow\n")),
    ("-2147483648 -1 *\n", (1, "", "integer overflow\n")),
    ("0" * 32 + "\n", (1, "", "token is too long\n")),
    ("1 " * 33 + "\n", (1, "", "stack is full\n")),
)


def check_calculator_cases(test, binary, *, runner=(), env=None, timeout=10):
    for expression, expected in CALCULATOR_CASES:
        with test.subTest(binary=binary.name, expression=expression):
            result = subprocess.run(
                [*runner, binary], input=expression, env=env,
                capture_output=True, text=True, timeout=timeout,
            )
            test.assertEqual((result.returncode, result.stdout, result.stderr), expected)
