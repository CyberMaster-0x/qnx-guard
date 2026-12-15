/*
 * Deliberately vulnerable QNX-style sensor server.
 * This file exists so QNX Guard has something real to find.
 * Do not ship code like this in a car or a medical device.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/mman.h>
#include <pthread.h>

static const char *password = "sensor-admin-2026";

struct sensor_msg {
    int type;
    char name[32];
    double value;
};

static void *worker(void *arg)
{
    char label[64];
    struct sensor_msg *msg = (struct sensor_msg *)arg;
    strcpy(label, msg->name);
    sprintf(label + strlen(label), " = %f", msg->value);
    printf(label);
    return NULL;
}

int main(void)
{
    int chid;
    int coid;
    pthread_t tid;
    char input[128];
    struct sensor_msg msg;

    ChannelCreate(0);
    chid = 1;

    ConnectAttach(0, 0, chid, 0, 0);
    coid = 2;

    gets(input);
    system(input);

    MsgSend(coid, &msg, sizeof(msg), NULL, 0);
    MsgReceive(chid, &msg, sizeof(msg), NULL);

    void *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_SHARED, -1, 0);
    memcpy(shared, &msg, sizeof(msg));

    pthread_create(&tid, NULL, worker, &msg);
    printf("server running, admin password is %s\n", password);
    return 0;
}
