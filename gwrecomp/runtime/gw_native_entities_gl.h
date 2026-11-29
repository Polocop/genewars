#ifndef GW_NATIVE_ENTITIES_GL_H
#define GW_NATIVE_ENTITIES_GL_H

/* Included by the host compositor after the terrain and atlas definitions. */
typedef struct gw_native_vertex {
    float x,y,z,u,v,owner,wx,wy,wz,effect;
} gw_native_vertex;

static struct {
    GLuint shader,mask_buf[2],mask,layers[3];
    GLint sprites,ownership,ring,offset,explore,view,sea_px,use_explore,light_on,sun,sunc,sky,plpos,plcol,plcount,reflect,vs_sea_px;
    int failed,valid[3],mask_slot;
} g_native_gl;

static int native_gl_init(void) {
    if(g_native_gl.failed) return 0;
    if(g_native_gl.shader) return 1;
    static const char *vs=
        "#version 120\n"
        "attribute vec3 a_pos; attribute vec2 a_uv; attribute float a_suv; attribute vec4 a_world;\n"
        "uniform float u_reflect,u_vs_sea_px;\n"
        "varying vec2 uv,canvas; varying float owner,effect; varying vec3 world;\n"
        "void main(){ vec3 p=a_pos; canvas=p.xy; world=a_world.xyz; effect=a_world.w;\n"
        "  if(u_reflect>0.5){ float h=world.z*39.19-u_vs_sea_px; p.y+=2.0*h; p.x=(p.x-128.0)*1.125; p.z+=0.0005*h; }\n"
        "  gl_Position=vec4(p.xy*2.0/vec2(1152.0,640.0)-1.0,p.z,1.0); uv=a_uv; owner=a_suv; }\n";
    static const char *fs=
        "#version 120\n"
        "uniform sampler2D u_sprites,u_ownership,u_ring,u_explore; uniform vec2 u_offset,u_view;\n"
        "uniform float u_light_on,u_reflect,u_use_explore,u_sea_px; uniform vec3 u_sun,u_sunc,u_sky;"
        "uniform vec4 u_plpos[16],u_plcol[16]; uniform int u_plcount;\n"
        "varying vec2 uv,canvas; varying float owner,effect; varying vec3 world;\n"
        "void main(){ vec2 p=floor(u_reflect>0.5?canvas:gl_FragCoord.xy), sz=vec2(1152.0,640.0);"
        " if(u_reflect>0.5 && world.z*39.19<u_sea_px) discard;"
        " if(p.x<128.0) discard;"
        " float ex=1.0;"
        " if(u_use_explore>0.5){"
        "   if(effect<1.5){"
        "     ex=texture2D(u_explore,(world.xy+u_view+0.5)/128.0).r;"
        "     if(ex<0.12) discard;"
        "   }"
        " } else {"
        "   vec2 r=vec2(128.0+mod(p.x-256.0+u_offset.x,1024.0),mod(p.y+u_offset.y,640.0));"
        "   if(texture2D(u_ring,(r+0.5)/sz).r<0.002) discard;"
        " }"
        " if(owner<0.0){"
        "   float r2=dot(uv,uv); if(r2>=1.0) discard;"
        "   float soft=(1.0-smoothstep(0.18,1.0,r2))*exp(-r2*0.65);"
        "   float grad=mix(1.0,0.78,smoothstep(-0.4,0.9,uv.x));"
        "   float fog_fade=(u_use_explore>0.5)?smoothstep(0.12,0.45,ex):1.0;"
        "   gl_FragColor=vec4(0.0,0.0,0.0,clamp((-owner)*soft*grad*fog_fade,0.0,0.78));"
        " } else {"
        "   vec4 c=texture2D(u_sprites,uv); if(c.a<=0.0) discard;"
        "   if(c.a<0.99 && effect<0.5) c.a=0.50;"
        "   if(u_light_on>0.5 && (effect<0.5 || effect>1.5)){"
        "     float mx=max(c.r,max(c.g,c.b)), mn=min(c.r,min(c.g,c.b));"
        "     float emissive=smoothstep(0.80,0.96,mx)*smoothstep(0.54,0.82,mx-mn)*(1.0-smoothstep(0.28,0.44,mn));"
        "     vec3 point=vec3(0.0);"
        "     if(u_plcount>0){"
        "       for(int i=0;i<16;i++){ if(i>=u_plcount) break;"
        "         vec3 d=u_plpos[i].xyz-world; d.xy=mod(d.xy+64.0,128.0)-64.0;"
        "         float a=max(0.0,1.0-length(d)/max(0.01,u_plpos[i].w));"
        "         point+=u_plcol[i].rgb*(u_plcol[i].w*a*a); }"
        "     }"
        "     vec3 tint=vec3(0.84)+0.11*u_sky+0.11*u_sunc;"
        "     vec3 lit=c.rgb*tint+(vec3(1.0)-c.rgb)*(0.26*point/(vec3(1.0)+point));"
        "     c.rgb=mix(lit,c.rgb,emissive);"
        "   } gl_FragColor=c;"
        " } }\n";
    g_native_gl.shader=tl_link(vs,fs);
    if(!g_native_gl.shader) { g_native_gl.failed=1; return 0; }
    g_native_gl.sprites=g_bloom.GetUniformLocation(g_native_gl.shader,"u_sprites");
    g_native_gl.ownership=g_bloom.GetUniformLocation(g_native_gl.shader,"u_ownership");
    g_native_gl.ring=g_bloom.GetUniformLocation(g_native_gl.shader,"u_ring");
    g_native_gl.offset=g_bloom.GetUniformLocation(g_native_gl.shader,"u_offset");
    g_native_gl.explore=g_bloom.GetUniformLocation(g_native_gl.shader,"u_explore");
    g_native_gl.view=g_bloom.GetUniformLocation(g_native_gl.shader,"u_view");
    g_native_gl.sea_px=g_bloom.GetUniformLocation(g_native_gl.shader,"u_sea_px");
    g_native_gl.vs_sea_px=g_bloom.GetUniformLocation(g_native_gl.shader,"u_vs_sea_px");
    g_native_gl.use_explore=g_bloom.GetUniformLocation(g_native_gl.shader,"u_use_explore");
    g_native_gl.light_on=g_bloom.GetUniformLocation(g_native_gl.shader,"u_light_on");
    g_native_gl.sun=g_bloom.GetUniformLocation(g_native_gl.shader,"u_sun");
    g_native_gl.sunc=g_bloom.GetUniformLocation(g_native_gl.shader,"u_sunc");
    g_native_gl.sky=g_bloom.GetUniformLocation(g_native_gl.shader,"u_sky");
    g_native_gl.plpos=g_bloom.GetUniformLocation(g_native_gl.shader,"u_plpos");
    g_native_gl.plcol=g_bloom.GetUniformLocation(g_native_gl.shader,"u_plcol");
    g_native_gl.plcount=g_bloom.GetUniformLocation(g_native_gl.shader,"u_plcount");
    g_native_gl.reflect=g_bloom.GetUniformLocation(g_native_gl.shader,"u_reflect");
    g_native_gl.mask_buf[0]=gm_tex(1152,640,GL_R8,GL_RED);
    g_native_gl.mask_buf[1]=gm_tex(1152,640,GL_R8,GL_RED);
    g_native_gl.mask=g_native_gl.mask_buf[0];
    for(unsigned i=0;i<3;i++) g_native_gl.layers[i]=gm_tex(1152,640,GL_RGBA8,GL_RGBA);
    g_bloom.BindFramebuffer(GL_FRAMEBUFFER,g_gl_mesh.fbo);
    for(unsigned i=0;i<3;i++) {
        g_bloom.FramebufferTexture2D(GL_FRAMEBUFFER,GL_COLOR_ATTACHMENT0,GL_TEXTURE_2D,g_native_gl.layers[i],0);
        if(!g_native_gl.layers[i] || g_bloom.CheckFramebufferStatus(GL_FRAMEBUFFER)!=GL_FRAMEBUFFER_COMPLETE)
            g_native_gl.failed=1;
    }
    g_bloom.FramebufferTexture2D(GL_FRAMEBUFFER,GL_COLOR_ATTACHMENT0,GL_TEXTURE_2D,g_gl_mesh.color,0);
    if(!g_native_gl.mask_buf[0] || !g_native_gl.mask_buf[1]) g_native_gl.failed=1;
    if(g_native_gl.failed) {
        g_bloom.DeleteTextures(2,g_native_gl.mask_buf);
        g_bloom.DeleteTextures(3,g_native_gl.layers);
        g_bloom.DeleteProgram(g_native_gl.shader);
        return 0;
    }
    return 1;
}

static float native_relative(int16_t q8,int origin) {
    const unsigned q=(unsigned)((int)q8-(origin&127)*256+16384)&32767u;
    return ((int)q-16384)/256.0f;
}

static float native_depth(float x,float y,float height) {
    return -0.004f*(x+y)-0.00025f*height;
}

static void native_quad(gw_native_vertex **out,gw_native_vertex a,gw_native_vertex b,
                        gw_native_vertex c,gw_native_vertex d) {
    gw_native_vertex *p=*out;
    p[0]=a; p[1]=b; p[2]=c;
    p[3]=c; p[4]=b; p[5]=d;
    *out+=6;
}

static float native_ground_hpx(const gw_terrain_mesh_draw *mesh,float rx,float ry) {
    const float cx=floorf(rx),cy=floorf(ry);
    const float fx=rx-cx,fy=ry-cy;
    const int c0=mesh->view_col+(int)cx,r0=mesh->view_row+(int)cy;
    const float h00=(float)tl_hpx(mesh,c0,r0);
    const float h11=(float)tl_hpx(mesh,c0+1,r0+1);
    if(fx>=fy) {
        const float h10=(float)tl_hpx(mesh,c0+1,r0);
        return h00+fx*(h10-h00)+fy*(h11-h10);
    }
    const float h01=(float)tl_hpx(mesh,c0,r0+1);
    return h00+fy*(h01-h00)+fx*(h11-h01);
}

static float native_slope_sink_px(const gw_terrain_mesh_draw *mesh,const gw_entity_3d_t *ent,
        unsigned w,float x,float y) {
    (void)mesh; (void)ent; (void)w; (void)x; (void)y;
    return 0.0f;
}

/* Fixed isometric camera footprint depth: sample MapHeight across the entity's
   base footprint (especially the camera-facing front edge +x, +y) and take the
   closest-to-camera depth so the supporting slope can NEVER cut through the
   plant's stem, base, or roots while foreground hills still occlude it. */
static float native_footprint_depth(const gw_terrain_mesh_draw *mesh,const gw_entity_3d_t *ent,
        unsigned w,float rx,float ry,float center_depth) {
    if(!mesh || !ent) return center_depth;
    const float alt_px=fmaxf(0.0f,(float)(ent->world_z_q6-ent->ground_q6*mesh->height_scale)/64.0f);
    if(alt_px>=6.0f) return center_depth-0.0030f;
    float r=0.55f;
    if(ent->type==GW_ENTITY_PLANT) r=fminf(1.60f,fmaxf(0.85f,(float)w/28.0f));
    else if(ent->type==GW_ENTITY_BUILDING) r=fminf(1.90f,fmaxf(0.95f,(float)w/30.0f));
    else if(ent->type==GW_ENTITY_EFFECT) r=1.20f;
    else r=fminf(0.90f,fmaxf(0.60f,(float)w/34.0f));
    static const float off[13][2]={
        {0.0f,0.0f},{0.5f,0.0f},{0.0f,0.5f},{0.5f,0.5f},
        {1.0f,0.0f},{0.0f,1.0f},{0.75f,0.75f},{1.0f,1.0f},
        {1.0f,0.45f},{0.45f,1.0f},
        {-0.6f,0.6f},{0.6f,-0.6f},{-0.65f,0.0f}
    };
    float zmin=center_depth;
    for(int k=0;k<13;k++) {
        const float sx=rx+off[k][0]*r,sy=ry+off[k][1]*r;
        const float h=native_ground_hpx(mesh,sx,sy);
        const float z=native_depth(sx,sy,h);
        if(z<zmin) zmin=z;
    }
    return zmin-(ent->type==GW_ENTITY_PLANT?0.0045f:0.0035f);
}

static void native_billboard(gw_native_vertex **out,const gw_native_draw *draw,
        gw_sprite_atlas_rect rect,unsigned owner,float front_depth,float wx,float wy) {
    const float bw=draw->draw_w?(float)draw->draw_w:(float)rect.w;
    const float bh=draw->draw_h?(float)draw->draw_h:(float)rect.h;
    const float x0=(float)draw->x,y0=(float)draw->y,x1=x0+bw,y1=y0+bh;
    const float z1=fmaxf(-0.990f,front_depth-(float)owner*0.000002f);
    const float z0=fmaxf(-0.995f,z1-bh*0.00025f);
    const float scale=1.0f/GW_SPRITE_ATLAS_SIZE;
    const float u0=rect.x*scale,v0=rect.y*scale,u1=(rect.x+rect.w)*scale,v1=(rect.y+rect.h)*scale;
    const float n=(float)owner;
    const float bottom=(draw->entity.world_z_q6/64.0f)*TL_ZS;
    const float top=bottom+bh*TL_ZS;
    const float alt_px=fmaxf(0.0f,(float)(draw->entity.world_z_q6-draw->entity.ground_q6*2)/64.0f);
    const float effect=(draw->entity.type==GW_ENTITY_SHIP || alt_px>=24.0f)?2.0f:
        (draw->entity.type==GW_ENTITY_EFFECT?1.0f:0.0f);
    native_quad(out,(gw_native_vertex){x0,y0,z0,u0,v0,n,wx,wy,top,effect},
        (gw_native_vertex){x1,y0,z0,u1,v0,n,wx,wy,top,effect},
        (gw_native_vertex){x0,y1,z1,u0,v1,n,wx,wy,bottom,effect},
        (gw_native_vertex){x1,y1,z1,u1,v1,n,wx,wy,bottom,effect});
}

/* Detect a 2D cast-shadow silhouette drawn through 0x90F90 destination blend
   (flags & 12) on non-effect/non-plant entities: dark translucent pixels only. */
static int native_is_shadow_blit(const gw_atlas_probe_frame *f,const gw_native_draw *d) {
    const unsigned slot=d->slot-1u;
    if(f->items[slot].key.blend!=GW_SPRITE_BLIT_DESTINATION) return 0;
    if(d->entity.type==GW_ENTITY_EFFECT || d->entity.type==GW_ENTITY_PLANT) return 0;
    const gw_sprite_atlas_key *k=&f->items[slot].key;
    const uint8_t *px=f->pixels+f->items[slot].offset;
    const size_t n=(size_t)k->width*k->height;
    unsigned opaque=0,lum_sum=0;
    for(size_t i=0;i<n;i++) {
        if(!px[i*4u+3u]) continue;
        opaque++;
        lum_sum+=(unsigned)px[i*4u]+(unsigned)px[i*4u+1u]+(unsigned)px[i*4u+2u];
    }
    return opaque>0u && (lum_sum/(opaque*3u))<56u;
}

static gw_native_vertex native_shadow_vertex(const gw_terrain_mesh_draw *mesh,
        float x,float y,float u,float v,float opacity) {
    const float h=native_ground_hpx(mesh,x,y);
    return (gw_native_vertex){32.0f*(x-y)+0.5f,16.0f*(x+y)-h+0.5f,
        native_depth(x,y,h)-0.0038f,
        u,v,-opacity,x,y,h*TL_ZS,0.0f};
}

/* Entity-aligned 4x4 subdivided shadow mesh conforming tightly to MapHeight
   so even small specialist shadows hug convex ridges and slopes without ever
   sinking underneath terrain triangles. */
enum { GW_NATIVE_SHADOW_VERTICES=32768 };
static void native_shadow(gw_native_vertex **out,gw_native_vertex *limit,
        const gw_terrain_mesh_draw *mesh,float cx,float cy,float dx,float dy,
        float length,float width,float opacity) {
    enum { SUB=4 };
    if(limit-*out<SUB*SUB*6) return;
    gw_native_vertex g[SUB+1][SUB+1];
    for(int j=0;j<=SUB;j++) {
        const float v=-1.0f+2.0f*(float)j/(float)SUB;
        for(int i=0;i<=SUB;i++) {
            const float u=-1.0f+2.0f*(float)i/(float)SUB;
            const float wx=cx+(u*length)*dx-(v*width)*dy;
            const float wy=cy+(u*length)*dy+(v*width)*dx;
            g[j][i]=native_shadow_vertex(mesh,wx,wy,u,v,opacity);
        }
    }
    for(int j=0;j<SUB;j++) for(int i=0;i<SUB;i++)
        native_quad(out,g[j][i],g[j][i+1],g[j+1][i],g[j+1][i+1]);
}

static void native_bind(int unit,GLuint tex,GLint loc) {
    g_bloom.ActiveTexture(GL_TEXTURE0+(GLenum)unit);
    g_bloom.BindTexture(GL_TEXTURE_2D,tex);
    g_bloom.Uniform1i(loc,unit);
}

/* The original observer supplies the exact last writer. Confirm direct
   RGBA conversions on those pixels before discarding their legacy colour.
   Tolerates isolated 2D overlays (cursor, selection arrows, drag box, horizon
   clean-up) by leaving mismatched pixels in 2D instead of rejecting the whole
   entity and causing flicker/jumps. */
static unsigned native_validate(const gw_interactive_visual_snapshot *v,uint8_t *owned,
                                uint8_t *accepted) {
    const gw_atlas_probe_frame *f=&v->atlas_probe;
    uint32_t hits[GW_NATIVE_DRAWS]={0};
    uint32_t misses[GW_NATIVE_DRAWS]={0};
    memset(owned,0,v->entity_coverage_bytes);
    for(unsigned i=0;i<f->draw_count;i++) accepted[i]=(uint8_t)(!f->draws[i].extra && g_native_uploaded[f->draws[i].slot-1u]);
    for(size_t p=0;p<v->entity_coverage_bytes;p++) {
        const unsigned ref=v->entity_coverage[p];
        if(!ref || ref>f->draw_count || !accepted[ref-1u]) continue;
        const gw_native_draw *d=&f->draws[ref-1u];
        const unsigned slot=d->slot-1u;
        const gw_sprite_atlas_key *k=&f->items[slot].key;
        const int x=(int)(p%GW_CANVAS_W)-d->x,y=(int)(p/GW_CANVAS_W)-d->y;
        if(x<0 || y<0 || x>=k->width || y>=k->height) {
            misses[ref-1u]++;
            continue;
        }
        const uint8_t *rgba=f->pixels+f->items[slot].offset+4u*((unsigned)y*k->width+(unsigned)x);
        const uint8_t *pal=v->palette+3u*v->canvas[p];
        if(!rgba[3] || (rgba[3]==255u &&
           (rgba[0]!=pal[0]*255u/63u || rgba[1]!=pal[1]*255u/63u || rgba[2]!=pal[2]*255u/63u))) {
            misses[ref-1u]++;
            continue;
        }
        hits[ref-1u]++;
        owned[p]=(uint8_t)ref;
    }
    unsigned count=0;
    for(unsigned i=0;i<f->draw_count;i++) {
        /* Never discard an uploaded 3D world entity because a 2D overlay (magnifying-glass cursor,
           selection arrows, another entity) overwrote its pixels in WScreen. Any unmatched pixels
           simply stay unowned so the 2D overlay renders cleanly on top. */
        if(!accepted[i]) {
            if(gw_entity_audit_enabled()) {
                static unsigned val_rejects;
                if(val_rejects++<200u)
                    gw_flag_trace("TRACE native_validate_reject turn=%u draw=%u owner=%08x type=%u extra=%u uploaded=%u%c",
                        f->turn,i,f->draws[i].entity.guest_address,f->draws[i].entity.type,
                        f->draws[i].extra,g_native_uploaded[f->draws[i].slot-1u],10);
            }
            continue;
        }
        count++;
    }
    /* Strict 1:1 2D shadow suppression: ONLY suppress 2D cast shadows (ref==241 rocket/ship,
       or ref in 242..250 EXCLUDING 244/k=4 which is bulbous plant foliage) inside the ground
       shadow box of an ACCEPTED 3D entity. Static bulbous plants keep 100% of WScreen pixels. */
    if(count) {
        int sbox[GW_NATIVE_DRAWS][4]; unsigned sbn=0;
        for(unsigned i=0;i<f->draw_count;i++) {
            if(!accepted[i]) continue;
            const gw_native_draw *d=&f->draws[i];
            if(d->entity.type==GW_ENTITY_EFFECT) continue;
            const gw_sprite_atlas_key *k=&f->items[d->slot-1u].key;
            sbox[sbn][0]=d->x-18;
            sbox[sbn][1]=d->y+(int)k->height-8;
            sbox[sbn][2]=d->x+(int)k->width+28;
            sbox[sbn][3]=d->y+(int)k->height+22;
            sbn++;
        }
        for(size_t p=0;p<v->entity_coverage_bytes;p++) {
            if(owned[p]) continue;
            const unsigned ref=v->entity_coverage[p];
            if(ref==241u) {
                owned[p]=255u;
            } else if(ref>=242u && ref<=250u && ref!=244u && sbn) {
                const int px=(int)(p%GW_CANVAS_W),py=(int)(p/GW_CANVAS_W);
                for(unsigned b=0;b<sbn;b++) {
                    if(px>=sbox[b][0] && px<=sbox[b][2] && py>=sbox[b][1] && py<=sbox[b][3]) {
                        owned[p]=255u;
                        break;
                    }
                }
            }
        }
    }
    return count;
}

static int native_gl_render(const gw_interactive_visual_snapshot *v,const gw_terrain_mesh_draw *mesh,int v4_native) {
    g_native_gl.valid[1]=0;
    if(!v || !v->atlas_active || (!v4_native && v->entity_coverage_bytes!=GW_CANVAS_W*GW_CANVAS_H) ||
       !v->atlas_probe.draw_count || !g_atlas_probe_gl.texture) return 0;
    static uint8_t ownership[GW_CANVAS_W*GW_CANVAS_H];
    const gw_atlas_probe_frame *f=&v->atlas_probe;
    uint8_t accepted[GW_NATIVE_DRAWS]={0};
    unsigned ready=0;
    if(v4_native) {
        for(unsigned i=0;i<f->draw_count && i<GW_NATIVE_DRAWS;i++) {
            const unsigned s=f->draws[i].slot;
            const int ok=(!f->draws[i].extra && s>=1u && s<=f->count && g_native_uploaded[s-1u]);
            accepted[i]=(uint8_t)ok;
            ready+=(unsigned)ok;
        }
    } else {
        ready=native_validate(v,ownership,accepted);
    }
    static unsigned reports;
    if(reports++<12u)
        gw_flag_trace("TRACE native entities turn=%u stride=%u verified=%u/%u v4=%d%c",
                      f->turn,GW_CANVAS_W,ready,f->draw_count,v4_native,10);
    if(!ready || !native_gl_init()) return 0;
    if(!v4_native) {
        g_native_gl.mask_slot^=1;
        g_native_gl.mask=g_native_gl.mask_buf[g_native_gl.mask_slot];
        g_bloom.ActiveTexture(GL_TEXTURE0);
        g_bloom.BindTexture(GL_TEXTURE_2D,g_native_gl.mask);
        g_bloom.PixelStorei(GL_UNPACK_ROW_LENGTH,0);
        g_bloom.TexSubImage2D(GL_TEXTURE_2D,0,0,0,1152,640,GL_RED,GL_UNSIGNED_BYTE,ownership);
    }

    static gw_native_vertex vertices[GW_NATIVE_SHADOW_VERTICES+6u*GW_NATIVE_DRAWS];
    gw_native_vertex *end=vertices;
    uint32_t seen[GW_NATIVE_DRAWS];
    unsigned seen_count=0;
    const float sun_len=sqrtf(g_t3.sun[0]*g_t3.sun[0]+g_t3.sun[1]*g_t3.sun[1]);
    const float dx=sun_len>0.01f?-g_t3.sun[0]/sun_len:1.0f;
    const float dy=sun_len>0.01f?-g_t3.sun[1]/sun_len:0.0f;
    int ship_shadow_emitted=0;
    unsigned spec_shadows=0,spec_seen=0;
    uint32_t spec_addrs[32];
    if(g_ini_terrain_3d_sprite_shadows) {
    for(unsigned i=0;i<f->draw_count;i++) {
        if(!accepted[i]) continue;
        const gw_native_draw *d=&f->draws[i];
        if(d->entity.type==GW_ENTITY_EFFECT || native_is_shadow_blit(f,d)) continue;
        unsigned j=0;
        while(j<seen_count && seen[j]!=d->entity.guest_address) j++;
        if(j<seen_count) continue;
        seen[seen_count++]=d->entity.guest_address;
        const gw_sprite_atlas_key *key=&f->items[d->slot-1u].key;
        const float x=native_relative(d->entity.world_x_q8,mesh->view_col);
        const float y=native_relative(d->entity.world_y_q8,mesh->view_row);
        const float spr_w=d->draw_w?(float)d->draw_w:(float)key->width;
        const float spr_h=d->draw_h?(float)d->draw_h:(float)key->height;
        float r_ao=0.36f,h_ref=spr_h;
        if(d->entity.type==GW_ENTITY_PLANT) r_ao=fminf(0.84f,fmaxf(0.32f,spr_w/66.0f));
        else if(d->entity.type==GW_ENTITY_BUILDING) r_ao=fminf(1.38f,fmaxf(0.50f,spr_w/52.0f));
        else if(d->entity.type==GW_ENTITY_SHIP) { r_ao=fminf(1.80f,fmaxf(0.55f,spr_w/54.0f)); ship_shadow_emitted=1; }
        else if(d->entity.type==GW_ENTITY_SPECIALIST) {
            /* Fixed footprint & height reference so specialist shadows never pulse/size-step across animation frames. */
            r_ao=0.34f; h_ref=33.0f;
            if(spec_seen<32u) spec_addrs[spec_seen++]=d->entity.guest_address;
            spec_shadows++;
        }
        else r_ao=fminf(0.58f,fmaxf(0.32f,spr_w/46.0f));
        const float h=fmaxf(0.0f,(d->entity.world_z_q6-d->entity.ground_q6*mesh->height_scale)/64.0f);
        const float cast=fminf(2.4f,fmaxf(0.32f,(h+h_ref*0.44f)*sun_len/
                         (39.19f*fmaxf(0.30f,g_t3.sun[2]))));
        /* Single unified 3D shadow per entity (no overlapping AO + cast double-darkening):
           anchored at feet when grounded, shifting smoothly along sun direction and softening with altitude. */
        const float air_shift=h>=4.0f?(h*sun_len/(39.19f*fmaxf(0.30f,g_t3.sun[2])))*0.50f:0.0f;
        const float alt_soft=1.0f/(1.0f+h*0.016f);
        const float base_op=(d->entity.type==GW_ENTITY_BUILDING)?0.58f:(d->entity.type==GW_ENTITY_PLANT?0.52f:0.56f);
        const float sh_len=r_ao*0.88f+cast*0.54f;
        const float sh_wid=r_ao*(0.92f+0.14f*fminf(1.0f,h/36.0f));
        native_shadow(&end,vertices+GW_NATIVE_SHADOW_VERTICES,mesh,
                      x+dx*(cast*0.36f+air_shift),y+dy*(cast*0.36f+air_shift),
                      dx,dy,sh_len,sh_wid,base_op*alt_soft);
    }
    /* Ethereal ship / landing rocket shadow fallback when not already emitted via GW_ENTITY_SHIP. */
    if(!ship_shadow_emitted && v->ev_ship_n>30 && mesh->count) {
        float sx_w=0.0f,sy_w=0.0f;
        const float scx=v->ev_ship_x+v->ev_ship_w*0.5f,scy=v->ev_ship_y+v->ev_ship_h*0.5f;
        const float dd=scx/32.0f,ss=scy/16.0f;
        float gx=(ss+dd)*0.5f,gy=(ss-dd)*0.5f;
        const float gh=native_ground_hpx(mesh,gx,gy);
        const float ss2=(scy+gh)/16.0f;
        sx_w=(ss2+dd)*0.5f; sy_w=(ss2-dd)*0.5f;
        const float rx_s=fminf(2.2f,fmaxf(0.55f,(float)v->ev_ship_w/58.0f));
        const float ry_s=fminf(1.8f,fmaxf(0.45f,(float)v->ev_ship_h/38.0f));
        native_shadow(&end,vertices+GW_NATIVE_SHADOW_VERTICES,mesh,
                      sx_w,sy_w,dx,dy,rx_s,ry_s,0.52f);
    }
    }
    const GLsizei shadows=(GLsizei)(end-vertices);
    float ter_depth[GW_NATIVE_DRAWS],sort_depth[GW_NATIVE_DRAWS],ent_rx[GW_NATIVE_DRAWS],ent_ry[GW_NATIVE_DRAWS];
    unsigned order[GW_NATIVE_DRAWS],norder=0;
    for(unsigned i=0;i<f->draw_count;i++) {
        if(!accepted[i]) continue;
        const gw_native_draw *d=&f->draws[i];
        const unsigned slot=d->slot-1u;
        if(native_is_shadow_blit(f,d)) continue;
        const float rx=native_relative(d->entity.world_x_q8,mesh->view_col);
        const float ry=native_relative(d->entity.world_y_q8,mesh->view_row);
        const float cdepth=native_depth(rx,ry,d->entity.world_z_q6/64.0f);
        ent_rx[i]=rx; ent_ry[i]=ry;
        sort_depth[i]=cdepth;
        ter_depth[i]=native_footprint_depth(mesh,&d->entity,g_native_rects[slot].w,rx,ry,cdepth);
        unsigned j=norder++;
        while(j && sort_depth[order[j-1u]]<sort_depth[i]) {
            order[j]=order[j-1u];
            j--;
        }
        order[j]=i;
    }
    for(unsigned j=0;j<norder;j++) {
        const unsigned i=order[j];
        const gw_native_draw *d=&f->draws[i];
        const unsigned slot=d->slot-1u;
        native_billboard(&end,d,g_native_rects[slot],i+1u,ter_depth[i],ent_rx[i],ent_ry[i]);
    }
    if(gw_entity_audit_enabled()) {
        static unsigned frame_audit_lines;
        if(frame_audit_lines<400u) {
            unsigned cnt[10]={0};
            for(unsigned j=0;j<norder;j++) {
                const unsigned t=f->draws[order[j]].entity.type;
                if(t<10u) cnt[t]++;
            }
            frame_audit_lines++;
            gw_flag_trace("TRACE native_3d_summary turn=%u v4=%d total=%u crea=%u plant=%u spec=%u bldg=%u eff=%u ship=%u spec_shadows=%u spec_seen=%u%c",
                f->turn,v4_native,norder,cnt[1],cnt[2],cnt[3],cnt[4],cnt[5],cnt[8],spec_shadows,spec_seen,10);
        }
    }

    g_bloom.BindFramebuffer(GL_FRAMEBUFFER,g_gl_mesh.fbo);
    g_bloom.FramebufferTexture2D(GL_FRAMEBUFFER,GL_COLOR_ATTACHMENT0,GL_TEXTURE_2D,g_native_gl.layers[1],0);
    g_gl_mesh.PushAttrib(GL_DEPTH_BUFFER_BIT|GL_ENABLE_BIT|GL_COLOR_BUFFER_BIT);
    g_bloom.Viewport(0,0,1152,640);
    g_bloom.Disable(GL_CULL_FACE); g_bloom.Disable(GL_DITHER);
    g_bloom.ClearColor(0.0f,0.0f,0.0f,1.0f); g_bloom.Clear(GL_COLOR_BUFFER_BIT);
    g_bloom.Enable(GL_DEPTH_TEST);
    g_gl_mesh.DepthFunc(GL_LEQUAL);
    g_gl_mesh.DepthMask(GL_FALSE);
    g_bloom.Enable(GL_BLEND);
    /* Store premultiplied colour and remaining background in alpha. */
    g_bloom.BlendFuncSeparate(GL_SRC_ALPHA,GL_ONE_MINUS_SRC_ALPHA,GL_ZERO,GL_ONE_MINUS_SRC_ALPHA);
    g_bloom.UseProgram(g_native_gl.shader);
    const float sea_px=1.5f*(float)(mesh->height_scale>0?mesh->height_scale:2);
    const int use_ex=v4_native && g_t3.ready && g_t3.explore_tex;
    g_bloom.Uniform1f(g_native_gl.reflect,0.0f);
    g_bloom.Uniform1f(g_native_gl.sea_px,sea_px);
    g_bloom.Uniform1f(g_native_gl.vs_sea_px,sea_px);
    g_bloom.Uniform1f(g_native_gl.use_explore,use_ex?1.0f:0.0f);
    g_bloom.Uniform2f(g_native_gl.view,(float)(mesh->view_col&127),(float)(mesh->view_row&127));
    g_bloom.Uniform1f(g_native_gl.light_on,g_t3.ready && g_ini_terrain_3d_entity_lighting?1.0f:0.0f);
    int lights=0;
    if(g_t3.ready) {
        g_t3.Uniform3f(g_native_gl.sun,g_t3.sun[0],g_t3.sun[1],g_t3.sun[2]);
        g_t3.Uniform3f(g_native_gl.sunc,g_t3.sunc[0],g_t3.sunc[1],g_t3.sunc[2]);
        g_t3.Uniform3f(g_native_gl.sky,g_t3.sky[0],g_t3.sky[1],g_t3.sky[2]);
        if(g_pl_on && g_ini_terrain_3d_lights && g_ini_terrain_3d_entity_lighting) lights=g_t3.pl_n;
        if(lights) {
            g_t3.Uniform4fv(g_native_gl.plpos,lights,&g_t3.pl_pos[0][0]);
            g_t3.Uniform4fv(g_native_gl.plcol,lights,&g_t3.pl_col[0][0]);
        }
    }
    g_bloom.Uniform1i(g_native_gl.plcount,lights);
    native_bind(0,g_atlas_probe_gl.texture,g_native_gl.sprites);
    native_bind(1,use_ex?0u:g_native_gl.mask,g_native_gl.ownership);
    native_bind(2,use_ex?0u:g_gm.t_ring,g_native_gl.ring);
    native_bind(3,use_ex?g_t3.explore_tex:0u,g_native_gl.explore);
    g_bloom.Uniform2f(g_native_gl.offset,(float)g_gm.ring_x,(float)g_gm.ring_y);
    g_bloom.BindBuffer(GL_ARRAY_BUFFER,g_bloom.vbo);
    g_bloom.BufferData(GL_ARRAY_BUFFER,(size_t)(end-vertices)*sizeof *vertices,vertices,GL_STREAM_DRAW);
    g_bloom.VertexAttribPointer(0,3,GL_FLOAT,GL_FALSE,sizeof *vertices,(const void *)0);
    g_bloom.VertexAttribPointer(1,2,GL_FLOAT,GL_FALSE,sizeof *vertices,(const void *)offsetof(gw_native_vertex,u));
    g_bloom.VertexAttribPointer(2,1,GL_FLOAT,GL_FALSE,sizeof *vertices,(const void *)offsetof(gw_native_vertex,owner));
    g_bloom.EnableVertexAttribArray(3);
    g_bloom.VertexAttribPointer(3,4,GL_FLOAT,GL_FALSE,sizeof *vertices,(const void *)offsetof(gw_native_vertex,wx));
    g_gl_mesh.DepthMask(GL_FALSE);
    g_bloom.Enable(GL_POLYGON_OFFSET_FILL);
    g_gl_mesh.PolygonOffset(-4.0f,-4.0f);
    g_bloom.DrawArrays(GL_TRIANGLES,0,shadows);
    g_bloom.Disable(GL_POLYGON_OFFSET_FILL);
    g_bloom.DrawArrays(GL_TRIANGLES,shadows,(GLsizei)(end-vertices)-shadows);
    if(g_t3.reflected[1]) {
        g_bloom.BindFramebuffer(GL_FRAMEBUFFER,g_t3.reflect_fbo);
        g_bloom.Viewport(0,0,TL_REFLECT_W,TL_REFLECT_H);
        g_bloom.Uniform1f(g_native_gl.reflect,1.0f);
        g_bloom.DrawArrays(GL_TRIANGLES,shadows,(GLsizei)(end-vertices)-shadows);
        g_bloom.BindFramebuffer(GL_FRAMEBUFFER,g_gl_mesh.fbo);
    }
    g_bloom.DisableVertexAttribArray(3);
    g_bloom.VertexAttribPointer(0,2,GL_FLOAT,GL_FALSE,6*sizeof(float),(const void *)0);
    g_bloom.VertexAttribPointer(1,2,GL_FLOAT,GL_FALSE,6*sizeof(float),(const void *)(2*sizeof(float)));
    g_bloom.VertexAttribPointer(2,2,GL_FLOAT,GL_FALSE,6*sizeof(float),(const void *)(4*sizeof(float)));
    g_gl_mesh.DepthMask(GL_TRUE);
    g_gl_mesh.PopAttrib();
    g_bloom.FramebufferTexture2D(GL_FRAMEBUFFER,GL_COLOR_ATTACHMENT0,GL_TEXTURE_2D,g_gl_mesh.color,0);
    g_bloom.ActiveTexture(GL_TEXTURE0);
    return g_native_gl.valid[1]=1;
}

static void native_gl_rotate(void) {
    const GLuint t=g_native_gl.layers[0];
    g_native_gl.layers[0]=g_native_gl.layers[1];
    g_native_gl.layers[1]=g_native_gl.layers[2];
    g_native_gl.layers[2]=t;
    g_native_gl.valid[0]=g_native_gl.valid[1];
    g_native_gl.valid[1]=0;
}

#endif
