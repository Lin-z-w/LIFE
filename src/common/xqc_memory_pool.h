/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_MEMORY_POOL_H_INCLUDED_
#define _XQC_MEMORY_POOL_H_INCLUDED_

#include <string.h>
#include <stdint.h>
#include <xquic/xquic.h>
#include <stdatomic.h>

#include "src/common/xqc_malloc.h"

#ifdef XQC_PROTECT_POOL_MEM
#ifndef XQC_SYS_WINDOWS
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <assert.h>
#include <pthread.h>
#include <errno.h>
extern pthread_mutex_t memory_pool_mutex;
#endif
#endif

/* Interfaces:
 * xqc_memory_pool_t *xqc_create_pool(size_t size)
 * void xqc_destroy_pool(xqc_memory_pool_t* pool)
 * void* xqc_palloc(xqc_memory_pool_t *pool, size_t size)
 * void* xqc_pnalloc(xqc_memory_pool_t *pool, size_t size)
 * void* xqc_pcalloc(xqc_memory_pool_t *pool, size_t size)
 */

/* 内存块元数据头（对齐到缓存行，避免伪共享） */
typedef struct xqc_memblock_header_s {
    atomic_int        ref_count;    // 引用计数（用于检测 Double Free）
    //size_t            block_size;   // 用户请求的实际大小（用于越界检测）
    //size_t            page_size;    // 内存页对齐大小
    uint64_t          magic;        // 魔数校验（防野指针）
} __attribute__((aligned(64))) xqc_memblock_header_t;

typedef struct xqc_memory_block_s {
    char       *last;
    char       *end;
    unsigned    failed;
    struct xqc_memory_block_s *next;
} xqc_memory_block_t;

typedef struct xqc_memory_large_s {
    struct xqc_memory_large_s *next;
    unsigned    size;
    char        data[0];
} xqc_memory_large_t;

typedef struct xqc_memory_pool_s {
    xqc_memory_block_t  block;
    xqc_memory_block_t *current;
    xqc_memory_large_t *large;  /* large chunk list */
    size_t              max;
#ifdef XQC_PROTECT_POOL_MEM
    xqc_bool_t          protect_block;
    size_t              page_size;
#endif
} xqc_memory_pool_t;

#define XQC_MAX_MALLOC_FROM_POOL (4096)
#define XQC_MEMBLOCK_MAGIC 0xDEADBEEFDEADBEEF

#ifdef XQC_PROTECT_POOL_MEM
static inline void *
xqc_mempool_malloc_protected(size_t size, size_t page_sz)
{
#ifndef XQC_SYS_WINDOWS
    //pthread_mutex_lock(&memory_pool_mutex);
    int ret;
    void *ptr = NULL;
    // 确保长度是页面大小的整数倍
    size_t aligned_len = sizeof(xqc_memblock_header_t);
    if (aligned_len % page_sz != 0) {
        aligned_len = (aligned_len + page_sz - 1) & ~(page_sz - 1);
    }
    size_t total_size = aligned_len+size;
    ret = posix_memalign(&ptr, page_sz, total_size);
    if (ret != 0) {
        printf("posix_memalign failed: %d", ret);
        //pthread_mutex_unlock(&memory_pool_mutex);
        return NULL;
    }
    /* 初始化元数据头 */
    xqc_memblock_header_t *header = (xqc_memblock_header_t *)ptr;
    atomic_init(&header->ref_count, 1);  // 初始引用计数为1
    header->magic = XQC_MEMBLOCK_MAGIC;

    /* 设置内存保护：元数据头只读，用户区域可读写 */
    /* 确保 page_sz 是系统页面大小的整数倍 */
    size_t page_size = getpagesize();
    if (page_sz % page_size != 0) {
        xqc_free(ptr);
        printf("page_sz dismatch");
        //pthread_mutex_unlock(&memory_pool_mutex);
        return NULL;
    }
    ret = mprotect(ptr, aligned_len, PROT_READ);//至少为page_sz
    if (ret != 0) {
        xqc_free(ptr);
        printf("mprotect header failed: %s", strerror(errno));
        //pthread_mutex_unlock(&memory_pool_mutex);
        return NULL;
    }
    //pthread_mutex_unlock(&memory_pool_mutex);
    /* 返回用户可用地址（跳过元数据头） */
    return (void*)((char *)ptr + aligned_len);//user_ptr
#else
    void *ptr = xqc_malloc(size + sizeof(xqc_memblock_header_t));
    if (ptr == NULL) {
        return NULL;
    }
    xqc_memblock_header_t *header = (xqc_memblock_header_t *)ptr;
    atomic_init(&header->ref_count, 1);  // 初始引用计数为1
    header->magic = XQC_MEMBLOCK_MAGIC;
    return (void*)((char*)ptr + sizeof(xqc_memblock_header_t));
#endif
}

static inline void
xqc_mempool_free_protected(void* ptr, size_t page_sz) {
#ifndef XQC_SYS_WINDOWS
    //pthread_mutex_lock(&memory_pool_mutex);
    int ret;
    size_t aligned_len = sizeof(xqc_memblock_header_t);
    if (aligned_len % page_sz != 0) {
        aligned_len = (aligned_len + page_sz - 1) & ~(page_sz - 1);
    }
    xqc_memblock_header_t *header = (xqc_memblock_header_t *)((char*)ptr - aligned_len);
    if (header->magic != XQC_MEMBLOCK_MAGIC) {
        //pthread_mutex_unlock(&memory_pool_mutex);
        return; // 防止野指针
    }
    //start = (void*)((char*)ptr - page_sz - sizeof(xqc_memblock_header_t));
    ret = mprotect(header, aligned_len, PROT_READ | PROT_WRITE);
    if (ret != 0) {
        printf("mprotect header failed: %s", strerror(errno));
    }
    if (atomic_fetch_sub(&header->ref_count, 1) != 1) {
        //pthread_mutex_unlock(&memory_pool_mutex);
        return; // 防止重复释放
    }
    xqc_free(header);
    //pthread_mutex_unlock(&memory_pool_mutex);
#else
    xqc_memblock_header_t *header = (xqc_memblock_header_t *)((char*)ptr - sizeof(xqc_memblock_header_t));
    if (header->magic != XQC_MEMBLOCK_MAGIC) {
        return; // 防止野指针
    }
    if (atomic_fetch_sub(&header->ref_count, 1) != 1) {
        return; // 防止重复释放
    }
    xqc_free(header);
#endif
    return;
}
#endif

#ifdef XQC_PROTECT_POOL_MEM
static inline xqc_memory_pool_t *
xqc_create_pool(size_t size, xqc_bool_t protect_block)
#else
static inline xqc_memory_pool_t *
xqc_create_pool(size_t size)
#endif
{
    if (size <= sizeof(xqc_memory_pool_t)) {
        return NULL;
    }

#ifdef XQC_PROTECT_POOL_MEM
    char *m;
#ifndef XQC_SYS_WINDOWS
    size_t page_sz = sysconf(_SC_PAGESIZE);
#else
    size_t page_sz = 4096;
#endif
    if (protect_block) {
        m = xqc_mempool_malloc_protected(size, page_sz);
    } else {
        m = xqc_malloc(size);
    }
#else
    char *m = xqc_malloc(size);
#endif
    if (m == NULL) {
        return NULL;
    }

    xqc_memory_pool_t *pool = (xqc_memory_pool_t *)m;
    pool->block.last = m + sizeof(xqc_memory_pool_t);
    pool->block.end = m + size;
    pool->block.failed = 0;
    pool->block.next = NULL;
#ifdef XQC_PROTECT_POOL_MEM
    pool->protect_block = protect_block;
    pool->page_size = page_sz;
#endif

    pool->current = &pool->block;
    pool->large = NULL;
    pool->max = size - sizeof(xqc_memory_pool_t);
    if (pool->max > XQC_MAX_MALLOC_FROM_POOL) {
        pool->max = XQC_MAX_MALLOC_FROM_POOL;
    }

    return pool;
}

static inline void
xqc_destroy_pool(xqc_memory_pool_t *pool)
{
    xqc_memory_block_t *block = pool->block.next;
    while (block) {
        xqc_memory_block_t *p = block;
        block = block->next;
#ifdef XQC_PROTECT_POOL_MEM
        if (pool->protect_block) {
            xqc_mempool_free_protected(p, pool->page_size);

        } else {
            xqc_free(p); 
        }
#else
        xqc_free(p);
#endif
    }

    xqc_memory_large_t *large = pool->large;
    while (large) {
        xqc_memory_large_t * p = large;
        large = large->next;
#ifdef XQC_PROTECT_POOL_MEM
        if (pool->protect_block) {
            xqc_mempool_free_protected(p, pool->page_size);
            
        } else {
            xqc_free(p); 
        }
#else
        xqc_free(p);
#endif
    }

#ifdef XQC_PROTECT_POOL_MEM
    if (pool->protect_block) {
        xqc_mempool_free_protected(pool, pool->page_size);
        
    } else {
        xqc_free(pool); 
    }
#else
    xqc_free(pool);
#endif
}

static inline void *
xqc_palloc_large(xqc_memory_pool_t *pool, size_t size)
{
#ifdef XQC_PROTECT_POOL_MEM
    xqc_memory_large_t *p;
    if (pool->protect_block) {
        p = xqc_mempool_malloc_protected(size + sizeof(xqc_memory_large_t), pool->page_size);
        
    } else {
        p = xqc_malloc(size + sizeof(xqc_memory_large_t));
    }
#else
    xqc_memory_large_t *p = xqc_malloc(size + sizeof(xqc_memory_large_t));
#endif

    if (p == NULL) {
        return NULL;
    }

    p->size = size;
    p->next = pool->large;
    pool->large = p;

    return p->data;
}

#define XQC_ALIGNMENT (16)
#define xqc_align_ptr(p, a) ((char *) (((uintptr_t)(p) + ((uintptr_t)a - 1)) & ~((uintptr_t)a - 1)))

static inline void *
xqc_palloc_block(xqc_memory_pool_t *pool, size_t size)
{
    size_t psize = pool->block.end - (char *)pool;

#ifdef XQC_PROTECT_POOL_MEM
    char *m;
    if (pool->protect_block) {
        m = xqc_mempool_malloc_protected(psize, pool->page_size);
        
    } else {
        m = xqc_malloc(psize);
    }
#else
    char *m = xqc_malloc(psize);
#endif
    
    if (m == NULL) {
        return NULL;
    }

    xqc_memory_block_t *b = (xqc_memory_block_t *)m;

    b->end = m + psize;

    m += sizeof(xqc_memory_block_t);
    m = xqc_align_ptr(m, XQC_ALIGNMENT);

    b->last = m + size;
    b->failed = 0;
    b->next = NULL;

    xqc_memory_block_t *block = pool->current;
    for (; block->next; block = block->next) {
        if (++block->failed > 4) {
            pool->current = block->next;
        }
    }

    block->next = b;

    return m;
}

/* aligned memory block access may be faster */
static inline void *
xqc_palloc(xqc_memory_pool_t *pool, size_t size)
{
    if (size < pool->max) {
        xqc_memory_block_t * block = pool->current;

        do {
            char *p = xqc_align_ptr(block->last, XQC_ALIGNMENT);
            if (block->end > p && (size_t)(block->end - p) >= size) {
                block->last = p + size;
                return p;
            }

            block = block->next;
        } while (block);

        return xqc_palloc_block(pool, size);
    }

    return xqc_palloc_large(pool, size);
}

/* allocate memory interface from pool, no alignment */
static inline void *
xqc_pnalloc(xqc_memory_pool_t *pool, size_t size)
{
    if (size < pool->max) {
        xqc_memory_block_t * block = pool->current;

        do {
            char *p = block->last;
            if (block->end > p && (size_t)(block->end - p) >= size) {
                block->last = p + size;
                return p;
            }

            block = block->next;
        } while (block);

        return xqc_palloc_block(pool, size);
    }

    return xqc_palloc_large(pool, size);
}

/* aligned and zeroed out */
static inline void *
xqc_pcalloc(xqc_memory_pool_t *pool, size_t size)
{
    void* p = xqc_palloc(pool, size);
    if (p) {
        memset(p, 0, size);
        return p;
    }
    return NULL;
}

/* TODO: xqc_pfree is needed */

#endif /*_XQC_MEMORY_POOL_H_INCLUDED_*/

