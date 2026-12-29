/* The C entry points of the device verification suite
 * (docs/design/verify.md, "Entry points"). */
#ifndef EURIPOS_VERIFY_H
#define EURIPOS_VERIFY_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Runs `scenario` and returns its JSON report, to be freed with
 * `euripos_verify_free`. Both strings are UTF-8.
 *
 * `scenario` is a scenario's name, or NULL or "all" for every one.
 * `settings` is a JSON object, or NULL for the defaults.
 * `announce` is called with `context` and an instruction for the person or
 * driver at the device, always on the calling thread; the instruction is
 * valid only during the call. It must return promptly, without waiting for
 * the person to act or to dismiss a dialog: a call that blocks for seconds
 * can pass for a suspend. NULL when nobody is there: each check that needs
 * someone is then skipped.
 *
 * It blocks until the scenario ends, so call it off the main thread. */
char *euripos_verify_run(const char *scenario, const char *settings,
                         void (*announce)(void *context, const char *instruction),
                         void *context);

/* Tells the suite that the app is in the foreground again, or, with false, in
 * the background. An app that calls it on every such move passes the setting
 * `lifecycle_events`, true. It returns at once, so the main thread may call it.
 *
 * After false, keep the app running for a moment: the connections that this
 * closes go when the thread inside `euripos_verify_run` next runs. */
void euripos_verify_lifecycle(bool foreground);

/* Frees a report. NULL is ignored. */
void euripos_verify_free(char *report);

#ifdef __cplusplus
}
#endif

#endif
