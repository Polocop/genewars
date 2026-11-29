#ifndef GW_SPRITE_90F90_H
#define GW_SPRITE_90F90_H

#include "gw_indexed_sprite.h"

enum gw_sprite_blit_kind {
    GW_SPRITE_BLIT_UNSUPPORTED,
    GW_SPRITE_BLIT_SOURCE,
    GW_SPRITE_BLIT_DESTINATION
};

static inline enum gw_sprite_blit_kind gw_sprite_90f90_kind(unsigned flags) {
    /* 0x90FDB / 0x90FF2 and 0x91056. Higher bits have separate contracts. */
    if(flags & ~15u) return GW_SPRITE_BLIT_UNSUPPORTED;
    return flags & 12u ? GW_SPRITE_BLIT_DESTINATION : GW_SPRITE_BLIT_SOURCE;
}

/* Selectors replace the C0–CF source band before the 256-entry remap.
   When guest_remap is NULL (0x904E0), an identity 0..255 base remap is used. */
static inline int gw_decode_sprite_90f90(const uint8_t *source,size_t source_size,
        unsigned width,unsigned height,const uint8_t palette[768],
        const uint8_t guest_remap[256],unsigned flags,unsigned selector,
        uint8_t *rgba,size_t rgba_size) {
    const enum gw_sprite_blit_kind kind=gw_sprite_90f90_kind(flags);
    if(kind==GW_SPRITE_BLIT_UNSUPPORTED) return 0;
    uint8_t remap[256];
    for(unsigned i=0;i<256;i++) {
        const unsigned index=(i>=0xc0u && i<=0xcfu)?(selector+(i&15u))&255u:i;
        remap[i]=guest_remap?guest_remap[index]:(uint8_t)index;
    }
    if(!gw_decode_indexed_sprite(source,source_size,width,height,palette,remap,
                                 flags&1u,flags&2u,rgba,rgba_size)) return 0;
    /* A destination-dependent call gets the requested translucent fallback.
       Skipped spans stay transparent. The renderer must disable depth writes. */
    if(kind==GW_SPRITE_BLIT_DESTINATION)
        for(size_t i=3;i<(size_t)width*height*4u;i+=4u)
            if(rgba[i]) rgba[i]=140;
    return 1;
}

/* Indexed 8bpp sprite decoder with full flags support (bits 0..3: flip X/Y +
   translucent glass/destination blend) for 0x98FB0, 0x99A20, 0x9A590, 0x9ADD0. */
static inline int gw_decode_sprite_indexed_flags(const uint8_t *source,size_t source_size,
        unsigned width,unsigned height,const uint8_t palette[768],
        const uint8_t *guest_remap,unsigned flags,uint8_t *rgba,size_t rgba_size) {
    const enum gw_sprite_blit_kind kind=gw_sprite_90f90_kind(flags);
    if(kind==GW_SPRITE_BLIT_UNSUPPORTED) return 0;
    if(!gw_decode_indexed_sprite(source,source_size,width,height,palette,guest_remap,
                                 flags&1u,flags&2u,rgba,rgba_size)) return 0;
    if(kind==GW_SPRITE_BLIT_DESTINATION)
        for(size_t i=3;i<(size_t)width*height*4u;i+=4u)
            if(rgba[i]) rgba[i]=140;
    return 1;
}

/* 4bpp creature RLE sprite decoder for 0x8B5B0/0x8F550 (single base) and
   0x8CDE0/0x8F0D0 (hybrid checkerboard base1a/base1b). */
static inline int gw_decode_creature_4bpp(const uint8_t *source,size_t source_size,
        unsigned width,unsigned height,const uint8_t palette[768],
        const uint8_t *remap,unsigned flags,int hybrid,
        unsigned base1a,unsigned base1b,unsigned base2,unsigned thresh,
        uint8_t *rgba,size_t rgba_size) {
    const enum gw_sprite_blit_kind kind=gw_sprite_90f90_kind(flags);
    if(!source || !palette || !rgba || !width || !height || width>255 || height>255 ||
       kind==GW_SPRITE_BLIT_UNSUPPORTED || rgba_size<(size_t)width*height*4u) return 0;
    const unsigned flip_x=flags&1u, flip_y=flags&2u;
    const uint8_t alpha=(kind==GW_SPRITE_BLIT_DESTINATION)?140u:255u;
    size_t offset=0;
    for(unsigned row=0;row<height;row++) {
        unsigned x=0;
        const unsigned y=flip_y?height-1u-row:row;
        for(;;) {
            if(offset>=source_size) return 0;
            const unsigned token=source[offset++];
            if(token==0u) break;
            const int opaque=token<128u;
            const unsigned span=opaque?token:256u-token;
            if(span>width-x) return 0;
            if(opaque) {
                const size_t need=(size_t)((span+1u)>>1);
                if(need>source_size-offset) return 0;
                for(unsigned i=0;i<span;i++,x++) {
                    const uint8_t byte=source[offset+(i>>1)];
                    const unsigned n=(i&1u)?(byte&0x0Fu):((byte>>4)&0x0Fu);
                    unsigned idx;
                    if(n<thresh) {
                        idx=(base2-(n>>2))&0xFFu;
                    } else {
                        const unsigned b=(hybrid && (((x^row)&1u)!=0u))?base1b:base1a;
                        idx=(b+n)&0xFFu;
                    }
                    if(remap) idx=remap[idx];
                    const unsigned column=flip_x?width-1u-x:x;
                    uint8_t *pixel=rgba+((size_t)y*width+column)*4u;
                    const uint8_t *rgb=palette+3u*idx;
                    pixel[0]=rgb[0]; pixel[1]=rgb[1]; pixel[2]=rgb[2]; pixel[3]=alpha;
                }
                offset+=need;
            } else {
                for(unsigned i=0;i<span;i++,x++) {
                    const unsigned column=flip_x?width-1u-x:x;
                    uint8_t *pixel=rgba+((size_t)y*width+column)*4u;
                    pixel[0]=pixel[1]=pixel[2]=pixel[3]=0;
                }
            }
        }
        while(x<width) {
            const unsigned column=flip_x?width-1u-x:x;
            uint8_t *pixel=rgba+((size_t)y*width+column)*4u;
            pixel[0]=pixel[1]=pixel[2]=pixel[3]=0;
            x++;
        }
    }
    return 1;
}
#endif
