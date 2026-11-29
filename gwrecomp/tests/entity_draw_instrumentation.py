"""Attach read-only host observers to the Gene Wars 1.1 entity draw path."""
import re


def instrument_entity_draws(source: str) -> str:
    owners = (0x79178, 0x7925B, 0x793BD, 0x793EC)
    blits = (
        (0x91A39, 0x904E0, "ebp", "ecx", "0u"),
        (0x91AB7, 0x904E0, "ebp", "ecx", "0u"),
        (0x91B60, 0x90F90, "ebp", "ecx", "MEM32(SS_BASE + esp)"),
        (0x91BE4, 0x90F90, "ebp", "ecx", "MEM32(SS_BASE + esp)"),
        (0x96670, 0x99A20, "MEM32(SS_BASE + esp)", "ecx", "0u"),
        (0x966F2, 0x99A20, "MEM32(SS_BASE + esp)", "ecx", "0u"),
        (0x96459, 0x98FB0, "ebp", "0u", "0u"),
        (0x964D5, 0x98FB0, "ebp", "0u", "0u"),
        (0x8FAEF, 0x8B5B0, "0u", "ecx", "SS_BASE + esp"),
        (0x8FB81, 0x8B5B0, "0u", "ecx", "SS_BASE + esp"),
        (0x8FC46, 0x8CDE0, "0u", "ecx", "SS_BASE + esp"),
        (0x8FCE3, 0x8CDE0, "0u", "ecx", "SS_BASE + esp"),
        (0x8FF36, 0x8F550, "0u", "ecx", "SS_BASE + esp"),
        (0x90053, 0x8F550, "0u", "ecx", "SS_BASE + esp"),
        (0x900FC, 0x8F0D0, "0u", "ecx", "SS_BASE + esp"),
        (0x90220, 0x8F0D0, "0u", "ecx", "SS_BASE + esp"),
        (0x967C2, 0x9A590, "0u", "ecx", "0u"),
        (0x9687B, 0x9A590, "0u", "ecx", "0u"),
        (0x96903, 0x9ADD0, "0u", "ecx", "SS_BASE + esp"),
        (0x969DE, 0x9ADD0, "0u", "ecx", "SS_BASE + esp"),
    )
    hooks = {}
    for site in owners:
        hooks[site] = (
            "{ unsigned int gw_previous_owner=gw_entity_draw_enter(DS_BASE+eax);",
            "gw_entity_draw_leave(gw_previous_owner); }",
        )
    for site, target, frame, sel, extra in blits:
        hooks[site] = (
            f"{{ unsigned int gw_previous_sprite=gw_entity_draw_sprite(0x{site:08X}u,0x{target:08X}u,DS_BASE,{frame},"
            f"eax,edx,ebx,{sel},{extra});",
            "gw_entity_draw_sprite_end(gw_previous_sprite); }",
        )

    watched = "|".join(f"{site:08X}" for site in hooks)
    pattern = re.compile(
        rf"^([ \t]*)(GW_RECOMP_(?:I)?CALL[^ \n]*[^\n]*?/\* 0x({watched}): call [^\n]*\*/[ \t]*)$",
        re.MULTILINE,
    )
    seen = set()

    def add_hook(match):
        indent, call, address = match.groups()
        site = int(address, 16)
        if site in seen:
            raise ValueError(f"duplicate entity draw call {address}")
        seen.add(site)
        before, after = hooks[site]
        lines = [indent + before, indent + call]
        if after:
            lines.append(indent + after)
        return "\n".join(lines)

    updated = pattern.sub(add_hook, source)
    missing = hooks.keys() - seen
    if missing:
        raise ValueError("missing entity draw calls: " + ", ".join(f"{site:#x}" for site in sorted(missing)))
    return (
        "unsigned int gw_entity_draw_enter(unsigned int);\n"
        "void gw_entity_draw_leave(unsigned int);\n"
        "void gw_entity_draw_sprite_end(unsigned int);\n"
        "unsigned int gw_entity_draw_sprite(unsigned int,unsigned int,unsigned int,unsigned int,"
        "unsigned int,unsigned int,unsigned int,unsigned int,unsigned int);\n"
        + updated
    )
