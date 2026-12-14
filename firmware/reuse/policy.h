/* The base owns this record. Keep it outside the profile, whose directory
 * can be temporarily absent during a Wi-Fi/setup transaction. */
#include <errno.h>
#include <sys/file.h>

#define POLICY "/rom/parapet.trust"
#define STATUS "/tmp/parapet-trust"
#define RESET "/tmp/slot-reset"
#define OWNERS 4

extern int valid_owner(const uint8_t *);

typedef struct {
    uint8_t pk[32];
    char label[32];
} Owner;

typedef struct {
    char magic[8];
    uint8_t base[32];
    uint32_t allow, count;
    Owner owner[OWNERS];
    uint8_t checksum[32];
} Policy;
_Static_assert(sizeof(Policy)==336, "policy format");
static Policy policy;

static void digest(const void *data, size_t n, uint8_t hash[32])
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx,data,n);
    sha256_final(&ctx,hash);
}

static void fingerprint(const uint8_t *pk, char hex[65])
{
    uint8_t hash[32];
    digest(pk,32,hash);
    for (int i=0;i<32;i++) sprintf(hex+2*i,"%02x",hash[i]);
}

static int well_formed(const Policy *p)
{
    if (p->allow>1 || p->count>OWNERS) return 0;
    for (unsigned i=0;i<p->count;i++) {
        const Owner *o = p->owner+i;
        if (!o->label[0] || o->label[31] || o->label[0]==' ' ||
            strspn(o->label,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._-")!=strlen(o->label) ||
            !memcmp(o->pk,key,32) || !valid_owner(o->pk)) return 0;
        for (unsigned j=0;j<i;j++)
            if (!memcmp(o->pk,p->owner[j].pk,32) || !strcmp(o->label,p->owner[j].label)) return 0;
    }
    return 1;
}

static void load_policy(const uint8_t base[32])
{
    policy = (Policy){.magic="GO2KPOL1"};
    memcpy(policy.base,base,32);
    int fd = open(POLICY,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return;
    Policy p;
    uint8_t hash[32];
    if (sized(fd,sizeof p) && read(fd,&p,sizeof p)==sizeof p) {
        digest(&p,sizeof p-32,hash);
        if (!memcmp(p.magic,policy.magic,8) && !memcmp(p.base,base,32) &&
            !memcmp(p.checksum,hash,32) && well_formed(&p)) policy=p;
    }
    close(fd);
}

static int trusted(const Header *h, const Policy *p)
{
    if (!memcmp(h->magic,"GO2KUNS1",8)) return p->allow && !memcmp(h->sig,zero,64);
    if (memcmp(h->magic,"GO2KAPP1",8)) return 0;
    if (authentic(key,h->sig,h->magic,sizeof *h-64)) return 1;
    for (unsigned i=0;i<p->count;i++)
        if (authentic(p->owner[i].pk,h->sig,h->magic,sizeof *h-64)) return 1;
    return 0;
}

/* RAM-only dashboard snapshot. Never used for verification. */
static void publish(const Header *running)
{
    unlink(STATUS ".new");
    FILE *f = fdopen(create(STATUS ".new"),"w");
    CHECK(f);
    char fp[65];
    fingerprint(key,fp);
    fprintf(f,"%u %s idle\n%s Release\n",policy.allow,
            !memcmp(running->magic,"GO2KUNS1",8) ? "Unsigned" : "Signed",fp);
    for (unsigned i=0;i<policy.count;i++) {
        fingerprint(policy.owner[i].pk,fp);
        fprintf(f,"%s %s\n",fp,policy.owner[i].label);
    }
    CHECK(!ferror(f) && !fclose(f) && !rename(STATUS ".new",STATUS));
}

static int propose(Policy *p, const char *request)
{
    if (!strcmp(request,"on") || !strcmp(request,"off")) {
        unsigned on = !strcmp(request,"on");
        if (on==p->allow) return 0;
        p->allow=on;
    } else if (!strncmp(request,"remove:",7)) {
        unsigned i;
        for (i=0;i<p->count;i++) {
            char fp[65];
            fingerprint(p->owner[i].pk,fp);
            if (!strcmp(fp,request+7)) break;
        }
        if (i==p->count) return 0;
        p->count--;
        p->owner[i]=p->owner[p->count];
        memset(&p->owner[p->count],0,sizeof(Owner));
    } else if (!strncmp(request,"add:",4)) {
        const char *hex=request+4;
        if (p->count==OWNERS || strspn(hex,"0123456789abcdef")!=64 ||
            hex[64]!=':' || strlen(hex+65)>31) return 0;
        Owner *o=p->owner+p->count++;
        for (int i=0;i<32;i++) {
            char pair[]={hex[2*i],hex[2*i+1],0};
            o->pk[i]=strtoul(pair,NULL,16);
        }
        strcpy(o->label,hex+65);
    } else return 0;
    return well_formed(p);
}

static int save_policy(Policy *next)
{
    digest(next,sizeof *next-32,next->checksum);
    unlink(POLICY ".new");
    int fd=open(POLICY ".new",O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY,0600);
    if (fd<0) return 0;
    int ok=write(fd,next,sizeof *next)==sizeof *next && !fsync(fd);
    if (close(fd) || !ok) return 0;
#ifdef REUSE_SIM
    if (getenv("REUSE_CUT")) _exit(77);
#endif
    if (rename(POLICY ".new",POLICY)) return 0;
    int dir=open("/rom",O_RDONLY|O_DIRECTORY);
    CHECK(dir>=0 && !fsync(dir) && !close(dir));
    load_policy(next->base);
    return !memcmp(next,&policy,sizeof policy);
}
