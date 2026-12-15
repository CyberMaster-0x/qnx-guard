/*
 * The same QNX-style sensor server written the safe way.
 * QNX Guard should give this file a clean score.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/neutrino.h>
#include <sys/mman.h>
#include <pthread.h>

struct sensor_msg {
    int type;
    char name[32];
    double value;
};

static void *worker(void *arg)
{
    char label[64];
    struct sensor_msg *msg = (struct sensor_msg *)arg;
    int written = snprintf(label, sizeof(label), "%s = %f", msg->name, msg->value);
    if (written < 0 || (size_t)written >= sizeof(label)) {
        return NULL;
    }
    fputs(label, stdout);
    return NULL;
}

int main(void)
{
    struct sensor_msg msg;
    pthread_t tid;

    int chid = ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK);
    if (chid == -1) {
        perror("ChannelCreate");
        return EXIT_FAILURE;
    }

    int coid = ConnectAttach(0, 0, chid, 0, _NTO_COF_CLOEXEC);
    if (coid == -1) {
        perror("ConnectAttach");
        return EXIT_FAILURE;
    }

    /* Bound the blocking time so a hung peer cannot wedge this thread. */
    uint64_t timeout_ns = 500000000ULL;
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND, NULL, &timeout_ns, NULL) == -1) {
        perror("TimerTimeout");
        return EXIT_FAILURE;
    }

    if (MsgSend(coid, &msg, sizeof(msg), NULL, 0) == -1) {
        perror("MsgSend");
        return EXIT_FAILURE;
    }

    if (MsgReceive(chid, &msg, sizeof(msg), NULL) == -1) {
        perror("MsgReceive");
        return EXIT_FAILURE;
    }

    void *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, -1, 0);
    if (shared == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }
    memcpy(shared, &msg, sizeof(msg));

    if (pthread_create(&tid, NULL, worker, &msg) != 0) {
        fprintf(stderr, "pthread_create failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }

    printf("server running\n");
    return EXIT_SUCCESS;
}
