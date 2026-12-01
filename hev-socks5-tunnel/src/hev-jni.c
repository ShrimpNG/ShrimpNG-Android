/*
 ============================================================================
 Name        : hev-jni.c
 Author      : hev <r@hev.cc>
 Copyright   : Copyright (c) 2019 - 2023 hev
 Description : Jave Native Interface
 ============================================================================
 */

#ifdef ANDROID

#include <errno.h>
#include <jni.h>
#include <pthread.h>

#include "hev-main.h"

#include "hev-jni.h"

/* clang-format off */
#ifndef PKGNAME
#define PKGNAME hev/htproxy
#endif
#ifndef CLSNAME
#define CLSNAME TProxyService
#endif
/* clang-format on */

#define STR(s) STR_ARG (s)
#define STR_ARG(c) #c
#define N_ELEMENTS(arr) (sizeof (arr) / sizeof ((arr)[0]))

typedef struct _ThreadData ThreadData;
struct _ThreadData
{
    const char *path;
    int fd;
};

static int is_working;
static pthread_t work_thread;
static pthread_mutex_t service_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t startup_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t startup_cond = PTHREAD_COND_INITIALIZER;
static int startup_done;
static int startup_result;

static jint native_start_service (JNIEnv *env, jobject thiz, jstring config_path,
                                  jint fd);
static void native_stop_service (JNIEnv *env, jobject thiz);
static jlongArray native_get_stats (JNIEnv *env, jobject thiz);

static JNINativeMethod native_methods[] = {
    { "TProxyStartService", "(Ljava/lang/String;I)I",
      (void *)native_start_service },
    { "TProxyStopService", "()V", (void *)native_stop_service },
    { "TProxyGetStats", "()[J", (void *)native_get_stats },
};

jint
JNI_OnLoad (JavaVM *vm, void *reserved)
{
    JNIEnv *env = NULL;
    jclass klass;
    int res;

    if (JNI_OK != (*vm)->GetEnv (vm, (void **)&env, JNI_VERSION_1_4))
        return JNI_ERR;

    klass = (*env)->FindClass (env, STR (PKGNAME) "/" STR (CLSNAME));
    if (!klass)
        return JNI_ERR;
    res = (*env)->RegisterNatives (env, klass, native_methods,
                                   N_ELEMENTS (native_methods));
    (*env)->DeleteLocalRef (env, klass);
    if (res != JNI_OK)
        return JNI_ERR;

    return JNI_VERSION_1_4;
}

static void
report_startup (int result)
{
    pthread_mutex_lock (&startup_mutex);
    startup_result = result;
    startup_done = 1;
    pthread_cond_signal (&startup_cond);
    pthread_mutex_unlock (&startup_mutex);
}

static void
on_ready (void)
{
    report_startup (0);
}

static void *
thread_handler (void *data)
{
    ThreadData tdata = *(ThreadData *)data;
    int res;

    res = hev_socks5_tunnel_main_from_file_ready (tdata.path, tdata.fd, on_ready);
    if (res != 0)
        report_startup (res);

    return NULL;
}

static jint
native_start_service (JNIEnv *env, jobject thiz, jstring config_path, jint fd)
{
    ThreadData tdata;
    int err, res;

    pthread_mutex_lock (&service_mutex);
    if (is_working) {
        res = -EBUSY;
        goto exit;
    }
    if (!config_path || fd < 0) {
        res = -EINVAL;
        goto exit;
    }

    tdata.fd = fd;
    tdata.path = (*env)->GetStringUTFChars (env, config_path, NULL);
    if (!tdata.path) {
        res = -ENOMEM;
        goto exit;
    }

    /* Serialize start/stop separately from the worker's readiness signal. */
    pthread_mutex_lock (&startup_mutex);
    startup_done = 0;
    err = pthread_create (&work_thread, NULL, thread_handler, &tdata);
    if (err) {
        res = -err;
    } else {
        while (!startup_done)
            pthread_cond_wait (&startup_cond, &startup_mutex);
        res = startup_result;
    }
    pthread_mutex_unlock (&startup_mutex);

    /* The worker no longer needs the path once it signals, even on success. */
    (*env)->ReleaseStringUTFChars (env, config_path, tdata.path);
    if (res == 0)
        is_working = 1;
    else if (!err)
        pthread_join (work_thread, NULL);
exit:
    pthread_mutex_unlock (&service_mutex);
    return res;
}

static void
native_stop_service (JNIEnv *env, jobject thiz)
{
    pthread_mutex_lock (&service_mutex);
    if (!is_working)
        goto exit;

    hev_socks5_tunnel_quit ();
    pthread_join (work_thread, NULL);

    is_working = 0;
exit:
    pthread_mutex_unlock (&service_mutex);
}

static jlongArray
native_get_stats (JNIEnv *env, jobject thiz)
{
    size_t tx_packets, rx_packets, tx_bytes, rx_bytes;
    jlongArray res;
    jlong array[4];

    hev_socks5_tunnel_stats (&tx_packets, &tx_bytes, &rx_packets, &rx_bytes);
    array[0] = tx_packets;
    array[1] = tx_bytes;
    array[2] = rx_packets;
    array[3] = rx_bytes;

    res = (*env)->NewLongArray (env, 4);
    (*env)->SetLongArrayRegion (env, res, 0, 4, array);
    return res;
}

#endif /* ANDROID */
