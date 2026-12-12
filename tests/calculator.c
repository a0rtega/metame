/* Read one expression with whitespace between tokens.
 * Use signed 32-bit integers and the operators +, -, and *.
 */

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { STACK_CAPACITY = 32 };

static const char *calculator_apply(char operator, int32_t stack[], size_t *count)
{
    if (*count < 2)
        return "missing operand";

    int64_t left = stack[*count - 2];
    int64_t right = stack[*count - 1];
    int64_t result;
    switch (operator) {
    case '+':
        result = left + right;
        break;
    case '-':
        result = left - right;
        break;
    case '*':
        result = left * right;
        break;
    default:
        return "invalid token";
    }

    if (result < INT32_MIN || result > INT32_MAX)
        return "integer overflow";

    --*count;
    stack[*count - 1] = (int32_t)result;
    return NULL;
}

static const char *calculator_process(const char *token, int32_t stack[], size_t *count)
{
    if (token[1] == '\0' && strchr("+-*", token[0]) != NULL)
        return calculator_apply(token[0], stack, count);

    char *end;
    errno = 0;
    intmax_t value = strtoimax(token, &end, 10);
    if (end == token || *end != '\0')
        return "invalid token";
    if (errno == ERANGE || value < INT32_MIN || value > INT32_MAX)
        return "integer overflow";
    if (*count == STACK_CAPACITY)
        return "stack is full";

    stack[*count] = (int32_t)value;
    ++*count;
    return NULL;
}

int main(void)
{
    int32_t stack[STACK_CAPACITY];
    size_t count = 0;
    const char *error = NULL;
    char token[32];

    while (scanf("%31s", token) == 1) {
        int next = getchar();
        if (next != EOF && !isspace(next)) {
            error = "token is too long";
            break;
        }

        error = calculator_process(token, stack, &count);
        if (error != NULL)
            break;
    }

    if (error == NULL && ferror(stdin))
        error = "input error";
    if (error == NULL && count != 1)
        error = "expected one result";
    if (error != NULL) {
        fprintf(stderr, "%s\n", error);
        return 1;
    }

    printf("%" PRId32 "\n", stack[0]);
    return 0;
}
