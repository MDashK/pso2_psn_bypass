#include <psp2/kernel/modulemgr.h>
#include <psp2/kernel/threadmgr.h>
#include <taihen.h>

#define SCE_NETCHECK_DIALOG_MODE_PSN          2
#define SCE_NETCHECK_DIALOG_MODE_PSN_ONLINE   3

#define SCE_COMMON_DIALOG_ERROR_NOT_IN_USE    0x80020411
#define SCE_COMMON_DIALOG_STATUS_NONE         0
#define SCE_COMMON_DIALOG_STATUS_FINISHED     2

// Username (online ID) usado no NetCheckDialog e no NpId falso (max. 16 caracteres)
#define PSN_USERNAME         "PSO2User"
#define USERNAME_MAX         16

// Enderecos dos stubs no eboot (confirmados via Ghidra)
// Offset = endereço virtual - base do segmento (0x81000000)
#define STUB_NetCheckDialogAbort     (0x83A90E24 - 0x81000000)
#define STUB_NetCheckDialogGetStatus (0x83A90E74 - 0x81000000)
#define STUB_NetCheckDialogTerm      (0x83A90EA4 - 0x81000000)
#define STUB_NetCheckDialogInit      (0x83A90ED4 - 0x81000000)
#define STUB_NetCheckDialogGetResult (0x83A90EF4 - 0x81000000)

// Stubs SceNpManager / SceNpCommon (analisados no Ghidra, eboot.bin.elf)
//   - Uma conta local (nunca ligada a PSN) faz sceNpManagerGetNpId falhar e o
//     service-state callback reportar SIGNED_OUT (1). O ecra de titulo
//     (FUN_82be86ce) trata ambos os casos como "PSN indisponivel" e volta ao title.
//   - Depois de escolher o servidor, o jogo pede um ticket a sceNpAuth e, se o
//     tamanho do ticket continuar a 0 durante 60s, mostra PSN_Connect_Error.
#define STUB_NpAuthDestroyRequest       (0x83A91D34 - 0x81000000) // NpCommon 14FC18AF
#define STUB_NpAuthGetTicket            (0x83A91D54 - 0x81000000) // NpCommon 59608D1C
#define STUB_NpAuthCreateStartRequest   (0x83A91D74 - 0x81000000) // NpCommon ED42079F
#define STUB_NpInit                     (0x83A91D84 - 0x81000000) // NpManager 04D9F484
#define STUB_NpActivityInit             (0x83A90CF4 - 0x81000000) // NpActivity E0FFEE97
#define STUB_NpTrophyInit               (0x83A91E04 - 0x81000000) // NpTrophy   34516838
#define STUB_NpCheckCallback            (0x83A91DA4 - 0x81000000) // NpManager 3B0AE9A9
#define STUB_NpManagerGetNpId           (0x83A91DB4 - 0x81000000) // NpManager 3C94B4B4

// Estado do servico NP: DAT_83ef3260 e' um ponteiro global (segmento 1, .data) para
// o objecto { vtable, state, signedOutFlag }. Offset dentro do segmento .data:
#define OFF_NPSTATE_PTR               (0x83EF3260 - 0x83ED7000)

#define SCE_NP_SERVICE_STATE_ONLINE   3
#define FAKE_AUTH_REQUEST_ID          0x4E50
#define FAKE_TICKET_SIZE              0x100

typedef struct SceCommonDialogParam {
    void *infobarParam;
    void *bgColor;
    void *dimmerColor;
    char  reserved[60];
    int   magic;
} SceCommonDialogParam;

typedef struct SceNetCheckDialogAgeRestriction {
    char countryCode[2];
    char age;
    char padding;
} SceNetCheckDialogAgeRestriction;

typedef struct SceNetCheckDialogParam {
    int                                    sdkVersion;
    SceCommonDialogParam                   commonParam;
    int                                    mode;
    int                                    npCommunicationId;
    int                                   *ps3ConnectParam;
    void                                  *groupName;
    int                                    timeoutUs;
    char                                   defaultAgeRestriction;
    char                                   padding[3];
    int                                    ageRestrictionCount;
    const SceNetCheckDialogAgeRestriction *ageRestriction;
    char                                   reserved[104];
} SceNetCheckDialogParam;

typedef struct SceNpOnlineId {
    char data[16];
    char term;
    char dummy[3];
} SceNpOnlineId;

typedef struct SceNpId {          // 0x24 bytes
    SceNpOnlineId handle;
    unsigned char opt[8];
    unsigned char reserved[8];
} SceNpId;

// SceNpAuthRequestParameter (0x24 bytes), layout confirmado no eboot
typedef void (*SceNpAuthCallback)(int id, int result, void *arg);
typedef struct SceNpAuthRequestParam {
    unsigned int      size;
    unsigned int      version;
    const char       *serviceId;
    const char       *cookie;
    unsigned int      cookieSize;
    const char       *entitlementId;
    unsigned int      consumedCount;
    SceNpAuthCallback callback;
    void             *cbArg;
} SceNpAuthRequestParam;

static const char g_psn_username[USERNAME_MAX + 1] = PSN_USERNAME;
static int  g_bypassed = 0;
#define NUM_HOOKS 5
static SceUID g_hooks[NUM_HOOKS];

// Estado do bypass de NP (conta local / sem PSN)

static SceNpAuthCallback g_authCb  = 0;        // callback original do jogo
static void             *g_authArg = 0;
static volatile int      g_authFakePending = 0; // ticket falso por entregar
static volatile int      g_fakeTicketId    = 0; // id cujo ticket e' falso (0 = nenhum)

static unsigned int g_dataBase = 0;     // base do segmento 1 (.data) do modulo pso2

// O callback do jogo (FUN_82fef9d8) guarda o estado em obj+4 e, ao passar a SIGNED_OUT,
// marca obj+8 = 1. O ecra de titulo volta atras quando obj+4 == 1.
static void force_np_online(void) {
    if (!g_dataBase) return;
    unsigned int obj = *(volatile unsigned int *)(g_dataBase + OFF_NPSTATE_PTR);
    if (obj < 0x80000000u || obj >= 0xA0000000u || (obj & 3)) return;
    volatile int *st = (volatile int *)(obj + 4);
    if (*st == 1) {
        *st = SCE_NP_SERVICE_STATE_ONLINE;
        *(volatile int *)(obj + 8) = 0;
    }
}

static void fake_fill_np_id(SceNpId *id) {
    char *p = (char *)id;
    for (int i = 0; i < (int)sizeof(SceNpId); i++) p[i] = 0;
    for (int i = 0; i < USERNAME_MAX && g_psn_username[i]; i++)
        id->handle.data[i] = g_psn_username[i];
}

// --- sceNetCheckDialogInit ---
static tai_hook_ref_t g_sceNetCheckDialogInit_hook;
static int sceNetCheckDialogInit_patched(SceNetCheckDialogParam *param) {
    if (param->mode == SCE_NETCHECK_DIALOG_MODE_PSN ||
        param->mode == SCE_NETCHECK_DIALOG_MODE_PSN_ONLINE) {
        g_bypassed = 1;
        return 0;
    }
    g_bypassed = 0;
    return TAI_CONTINUE(int, g_sceNetCheckDialogInit_hook, param);
}

// --- sceNetCheckDialogGetStatus ---
static tai_hook_ref_t g_sceNetCheckDialogGetStatus_hook;
static int sceNetCheckDialogGetStatus_patched(void) {
    int ret = TAI_CONTINUE(int, g_sceNetCheckDialogGetStatus_hook);
    if (g_bypassed &&
        (ret == SCE_COMMON_DIALOG_ERROR_NOT_IN_USE ||
         ret == SCE_COMMON_DIALOG_STATUS_NONE))
        ret = SCE_COMMON_DIALOG_STATUS_FINISHED;
    return ret;
}

// --- sceNetCheckDialogGetResult ---
static tai_hook_ref_t g_sceNetCheckDialogGetResult_hook;
static int sceNetCheckDialogGetResult_patched(void *result) {
    if (g_bypassed && result != NULL) {
        *(int *)result = 0;
        char *loginId = (char *)result + 4;
        const char *src = g_psn_username;
        int i = 0;
        while (i < USERNAME_MAX && src[i] != '\0') { loginId[i] = src[i]; i++; }
        loginId[i] = '\0';
        return 0;
    }
    return TAI_CONTINUE(int, g_sceNetCheckDialogGetResult_hook, result);
}

// --- sceNetCheckDialogTerm ---
static tai_hook_ref_t g_sceNetCheckDialogTerm_hook;
static int sceNetCheckDialogTerm_patched(void) {
    int ret = TAI_CONTINUE(int, g_sceNetCheckDialogTerm_hook);
    if (ret == SCE_COMMON_DIALOG_ERROR_NOT_IN_USE) ret = 0;
    g_bypassed = 0;
    return ret;
}

// --- sceNetCheckDialogAbort ---
static tai_hook_ref_t g_sceNetCheckDialogAbort_hook;
static int sceNetCheckDialogAbort_patched(void) {
    int ret = TAI_CONTINUE(int, g_sceNetCheckDialogAbort_hook);
    if (ret == SCE_COMMON_DIALOG_ERROR_NOT_IN_USE) ret = 0;
    return ret;
}

// ===========================================================================
// Bypass de SceNp* para contas locais (sem PSN).
// Regra geral: tenta primeiro a chamada real; so quando falha (conta local /
// offline) e' que devolvemos valores falsos. Assim uma conta PSN real continua
// a funcionar como antes.
// ===========================================================================

// --- sceNpManagerGetNpId ---
static tai_hook_ref_t g_sceNpManagerGetNpId_hook;
static int sceNpManagerGetNpId_patched(SceNpId *npId) {
    int ret = TAI_CONTINUE(int, g_sceNpManagerGetNpId_hook, npId);
    if (ret >= 0 || npId == NULL) return ret;
    fake_fill_np_id(npId);
    return 0;
}

// --- sceNpAuthCreateStartRequest ---
// Wrapper do callback: se o pedido real terminar com erro, entregamos um
// ticket falso em vez do erro (o jogo so olha para o tamanho != 0).
static void npauth_callback_wrapper(int id, int result, void *arg) {
    (void)arg;
    if (result <= 0) {
        g_fakeTicketId = id;
        result = FAKE_TICKET_SIZE;
    }
    if (g_authCb) g_authCb(id, result, g_authArg);
}

static tai_hook_ref_t g_sceNpAuthCreateStartRequest_hook;
static int sceNpAuthCreateStartRequest_patched(const SceNpAuthRequestParam *param) {
    SceNpAuthRequestParam local;
    int ret;

    if (param == NULL || param->size < sizeof(local))
        return TAI_CONTINUE(int, g_sceNpAuthCreateStartRequest_hook, param);

    local = *param;
    g_authCb  = param->callback;
    g_authArg = param->cbArg;
    local.callback = npauth_callback_wrapper;

    ret = TAI_CONTINUE(int, g_sceNpAuthCreateStartRequest_hook, &local);
    if (ret >= 0) return ret;

    // Falhou (conta local): ticket falso entregue no proximo sceNpCheckCallback
    g_fakeTicketId    = FAKE_AUTH_REQUEST_ID;
    g_authFakePending = 1;
    return FAKE_AUTH_REQUEST_ID;
}

// --- sceNpAuthGetTicket ---
static tai_hook_ref_t g_sceNpAuthGetTicket_hook;
static int sceNpAuthGetTicket_patched(int id, void *buf, unsigned int len) {
    if (g_fakeTicketId != 0 && id == g_fakeTicketId) {
        if (buf == NULL) return FAKE_TICKET_SIZE;
        unsigned int n = len < FAKE_TICKET_SIZE ? len : FAKE_TICKET_SIZE;
        char *p = (char *)buf;
        for (unsigned int i = 0; i < n; i++) p[i] = 0;
        const char *tag = "PSO2-NOPSN:";
        unsigned int k = 0;
        for (int i = 0; tag[i] && k < n; i++) p[k++] = tag[i];
        for (int i = 0; g_psn_username[i] && k < n; i++) p[k++] = g_psn_username[i];
        return (int)n;
    }
    return TAI_CONTINUE(int, g_sceNpAuthGetTicket_hook, id, buf, len);
}

// --- sceNpAuthDestroyRequest ---
static tai_hook_ref_t g_sceNpAuthDestroyRequest_hook;
static int sceNpAuthDestroyRequest_patched(int id) {
    if (id == FAKE_AUTH_REQUEST_ID) {
        g_authFakePending = 0;
        g_fakeTicketId = 0;
        return 0;
    }
    int ret = TAI_CONTINUE(int, g_sceNpAuthDestroyRequest_hook, id);
    if (id == g_fakeTicketId) g_fakeTicketId = 0;
    return ret;
}

// --- sceNpCheckCallback ---
// Chamada pelo jogo em cada frame. Aqui: (1) se o servico NP reportou SIGNED_OUT
// (conta local) forcamos ONLINE no objecto do jogo, antes de o ecra de titulo o ler;
// (2) entregamos o callback do ticket falso.
static tai_hook_ref_t g_sceNpCheckCallback_hook;
static int sceNpCheckCallback_patched(void) {
    int ret = TAI_CONTINUE(int, g_sceNpCheckCallback_hook);
    force_np_online();
    if (g_authFakePending) {
        g_authFakePending = 0;
        if (g_authCb) g_authCb(FAKE_AUTH_REQUEST_ID, FAKE_TICKET_SIZE, g_authArg);
    }
    return ret < 0 ? 0 : ret;
}

// ===========================================================================
// Instalacao atrasada dos hooks de SceNp*
// ===========================================================================

typedef struct {
    unsigned int      offset;   // offset do stub no segmento 0
    tai_hook_ref_t   *ref;
    const void       *func;
    SceUID            id;       // <0 enquanto nao instalado
} DelayedHook;

static SceUID g_modid = 0;
static volatile int g_running = 1;

static DelayedHook g_npHooks[] = {
    { STUB_NpCheckCallback,          &g_sceNpCheckCallback_hook,          sceNpCheckCallback_patched,          -1 },
    { STUB_NpManagerGetNpId,         &g_sceNpManagerGetNpId_hook,         sceNpManagerGetNpId_patched,         -1 },
    { STUB_NpAuthCreateStartRequest, &g_sceNpAuthCreateStartRequest_hook, sceNpAuthCreateStartRequest_patched, -1 },
    { STUB_NpAuthGetTicket,          &g_sceNpAuthGetTicket_hook,          sceNpAuthGetTicket_patched,          -1 },
    { STUB_NpAuthDestroyRequest,     &g_sceNpAuthDestroyRequest_hook,     sceNpAuthDestroyRequest_patched,     -1 },
};
#define NUM_NP_HOOKS ((int)(sizeof(g_npHooks) / sizeof(g_npHooks[0])))

// Um stub por resolver contem o placeholder "mvn r0,#0" (0xE3E00000); depois de o
// kernel resolver o import passa a ser outra coisa.
#define UNRESOLVED_STUB_WORD 0xE3E00000u

static int np_hook_thread(SceSize args, void *argp) {
    SceKernelModuleInfo mi;
    mi.size = sizeof(mi);
    if (sceKernelGetModuleInfo(g_modid, &mi) < 0) return 0;
    unsigned int textBase = (unsigned int)mi.segments[0].vaddr;
    g_dataBase            = (unsigned int)mi.segments[1].vaddr;

    // Stubs que tem de estar TODOS resolvidos antes de tocarmos em qualquer um:
    // os de NpCommon / NpManager (hooks) e ainda sceNpInit, NpActivity e NpTrophy.
    // Mexer num stub enquanto o kernel esta a ligar o np_manager.suprx faz o
    // carregamento falhar com 0x8002D00A (INVALID_STUB).
    static const unsigned int watch[] = {
        STUB_NpAuthDestroyRequest, STUB_NpAuthGetTicket, STUB_NpAuthCreateStartRequest,
        STUB_NpInit, STUB_NpCheckCallback, STUB_NpManagerGetNpId,
        STUB_NpActivityInit, STUB_NpTrophyInit,
    };
    const int nWatch = (int)(sizeof(watch) / sizeof(watch[0]));

    // espera ate ~5 minutos (o NP so carrega durante o arranque do jogo)
    int ready = 0;
    for (int tries = 0; tries < 60000 && g_running && !ready; tries++) {
        ready = 1;
        for (int i = 0; i < nWatch; i++)
            if (*(volatile unsigned int *)(textBase + watch[i]) == UNRESOLVED_STUB_WORD) { ready = 0; break; }
        if (!ready) sceKernelDelayThread(5000);
    }
    if (!ready || !g_running) return 0;

    // deixa o kernel e o jogo acabarem de inicializar o NP
    sceKernelDelayThread(2000 * 1000);

    for (int i = 0; i < NUM_NP_HOOKS; i++) {
        DelayedHook *h = &g_npHooks[i];
        h->id = taiHookFunctionOffset(h->ref, g_modid, 0, h->offset, 0, h->func);
        if (h->id < 0) h->id = -2;   // falhou
    }
    return 0;
}

// ===========================================================================

void _start() __attribute__((weak, alias("module_start")));

int module_start(SceSize argc, const void *args) {
    // Obtém o UID real do módulo PSO2
    tai_module_info_t info;
    info.size = sizeof(info);
    int ret = taiGetModuleInfo("pso2", &info);
    SceUID modid = (ret >= 0) ? info.modid : (SceUID)TAI_MAIN_MODULE;

    g_hooks[0] = taiHookFunctionOffset(&g_sceNetCheckDialogInit_hook,
                    modid, 0, STUB_NetCheckDialogInit, 0,
                    sceNetCheckDialogInit_patched);
    g_hooks[1] = taiHookFunctionOffset(&g_sceNetCheckDialogGetStatus_hook,
                    modid, 0, STUB_NetCheckDialogGetStatus, 0,
                    sceNetCheckDialogGetStatus_patched);
    g_hooks[2] = taiHookFunctionOffset(&g_sceNetCheckDialogGetResult_hook,
                    modid, 0, STUB_NetCheckDialogGetResult, 0,
                    sceNetCheckDialogGetResult_patched);
    g_hooks[3] = taiHookFunctionOffset(&g_sceNetCheckDialogTerm_hook,
                    modid, 0, STUB_NetCheckDialogTerm, 0,
                    sceNetCheckDialogTerm_patched);
    g_hooks[4] = taiHookFunctionOffset(&g_sceNetCheckDialogAbort_hook,
                    modid, 0, STUB_NetCheckDialogAbort, 0,
                    sceNetCheckDialogAbort_patched);

    // Hooks de SceNp* (conta local / sem PSN): instalados mais tarde (ver np_hook_thread),
    // porque os stubs de SceNp* so sao resolvidos quando o jogo carrega o modulo NP via
    // sceSysmodule. Hookar um stub ainda por resolver faz o np_manager.suprx falhar
    // com 0x8002D00A (INVALID_STUB) e o jogo crasha em sceNpInit.
    g_modid = modid;
    SceUID thid = sceKernelCreateThread("pso2_np_hook", np_hook_thread, 0x40, 0x4000, 0, 0, NULL);
    if (thid >= 0) sceKernelStartThread(thid, 0, NULL);
    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize argc, const void *args) {
    if (g_hooks[0] >= 0) taiHookRelease(g_hooks[0], g_sceNetCheckDialogInit_hook);
    if (g_hooks[1] >= 0) taiHookRelease(g_hooks[1], g_sceNetCheckDialogGetStatus_hook);
    if (g_hooks[2] >= 0) taiHookRelease(g_hooks[2], g_sceNetCheckDialogGetResult_hook);
    if (g_hooks[3] >= 0) taiHookRelease(g_hooks[3], g_sceNetCheckDialogTerm_hook);
    if (g_hooks[4] >= 0) taiHookRelease(g_hooks[4], g_sceNetCheckDialogAbort_hook);
    g_running = 0;
    for (int i = 0; i < NUM_NP_HOOKS; i++)
        if (g_npHooks[i].id >= 0) taiHookRelease(g_npHooks[i].id, *g_npHooks[i].ref);
    return SCE_KERNEL_STOP_SUCCESS;
}
