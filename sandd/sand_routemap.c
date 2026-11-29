// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SAND v2 - route-maps for redistribution
 *
 * Matches: ip address [prefix-list], ipv6 address [prefix-list], metric,
 * tag.  Sets: metric (absolute, +N or -N).  The object a route-map is
 * applied to is a struct sand_rmap_obj describing the redistributed route.
 */

#include <zebra.h>

#include "memory.h"
#include "prefix.h"
#include "routemap.h"
#include "filter.h"
#include "plist.h"
#include "log.h"

#include "sandd/sandd.h"

/* ------------------------------------------------------------------ */
/* match ip address ACCESS-LIST / match ipv6 address ACCESS-LIST        */
/* ------------------------------------------------------------------ */

static enum route_map_cmd_result_t
sand_match_address(afi_t afi, void *rule, const struct prefix *p)
{
	struct access_list *al = access_list_lookup(afi, (char *)rule);

	if (!al)
		return RMAP_NOMATCH;
	return access_list_apply(al, p) == FILTER_DENY ? RMAP_NOMATCH
						       : RMAP_MATCH;
}

static enum route_map_cmd_result_t
route_match_ip_address(void *rule, const struct prefix *p, void *object)
{
	if (p->family != AF_INET)
		return RMAP_NOMATCH;
	return sand_match_address(AFI_IP, rule, p);
}

static enum route_map_cmd_result_t
route_match_ipv6_address(void *rule, const struct prefix *p, void *object)
{
	if (p->family != AF_INET6)
		return RMAP_NOMATCH;
	return sand_match_address(AFI_IP6, rule, p);
}

static void *route_match_str_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_str_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_ip_address_cmd = {
	"ip address",
	route_match_ip_address,
	route_match_str_compile,
	route_match_str_free,
};

static const struct route_map_rule_cmd route_match_ipv6_address_cmd = {
	"ipv6 address",
	route_match_ipv6_address,
	route_match_str_compile,
	route_match_str_free,
};

/* ------------------------------------------------------------------ */
/* match ip(v6) address prefix-list NAME                                */
/* ------------------------------------------------------------------ */

static enum route_map_cmd_result_t
sand_match_plist(afi_t afi, void *rule, const struct prefix *p)
{
	struct prefix_list *pl = prefix_list_lookup(afi, (char *)rule);

	if (!pl)
		return RMAP_NOMATCH;
	return prefix_list_apply(pl, p) == PREFIX_DENY ? RMAP_NOMATCH
						       : RMAP_MATCH;
}

static enum route_map_cmd_result_t
route_match_ip_address_plist(void *rule, const struct prefix *p, void *object)
{
	if (p->family != AF_INET)
		return RMAP_NOMATCH;
	return sand_match_plist(AFI_IP, rule, p);
}

static enum route_map_cmd_result_t
route_match_ipv6_address_plist(void *rule, const struct prefix *p, void *object)
{
	if (p->family != AF_INET6)
		return RMAP_NOMATCH;
	return sand_match_plist(AFI_IP6, rule, p);
}

static const struct route_map_rule_cmd route_match_ip_address_plist_cmd = {
	"ip address prefix-list",
	route_match_ip_address_plist,
	route_match_str_compile,
	route_match_str_free,
};

static const struct route_map_rule_cmd route_match_ipv6_address_plist_cmd = {
	"ipv6 address prefix-list",
	route_match_ipv6_address_plist,
	route_match_str_compile,
	route_match_str_free,
};

/* ------------------------------------------------------------------ */
/* match metric N / match tag N                                         */
/* ------------------------------------------------------------------ */

static void *route_match_u32_compile(const char *arg)
{
	uint32_t *v = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*v));
	char *end = NULL;
	unsigned long l = strtoul(arg, &end, 10);

	if (!end || *end != '\0') {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, v);
		return NULL;
	}
	*v = l;
	return v;
}

static void route_match_u32_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static enum route_map_cmd_result_t
route_match_metric(void *rule, const struct prefix *p, void *object)
{
	struct sand_rmap_obj *o = object;

	return o->src_metric == *(uint32_t *)rule ? RMAP_MATCH : RMAP_NOMATCH;
}

static enum route_map_cmd_result_t
route_match_tag(void *rule, const struct prefix *p, void *object)
{
	struct sand_rmap_obj *o = object;

	return o->tag == *(uint32_t *)rule ? RMAP_MATCH : RMAP_NOMATCH;
}

static const struct route_map_rule_cmd route_match_metric_cmd = {
	"metric",
	route_match_metric,
	route_match_u32_compile,
	route_match_u32_free,
};

static const struct route_map_rule_cmd route_match_tag_cmd = {
	"tag",
	route_match_tag,
	route_match_u32_compile,
	route_match_u32_free,
};

/* ------------------------------------------------------------------ */
/* set metric [+|-]N                                                    */
/* ------------------------------------------------------------------ */

struct sand_metric_mod {
	char op; /* '=', '+', '-' */
	uint32_t value;
};

static void *route_set_metric_compile(const char *arg)
{
	struct sand_metric_mod *m;
	char *end = NULL;
	const char *p = arg;
	char op = '=';
	unsigned long v;

	if (*p == '+' || *p == '-')
		op = *p++;
	if (*p < '0' || *p > '9')
		return NULL;
	v = strtoul(p, &end, 10);
	if (!end || *end != '\0')
		return NULL;
	if (v > SAND_METRIC_MAX)
		v = SAND_METRIC_MAX;
	m = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*m));
	m->op = op;
	m->value = v;
	return m;
}

static void route_set_metric_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static enum route_map_cmd_result_t
route_set_metric(void *rule, const struct prefix *p, void *object)
{
	struct sand_metric_mod *m = rule;
	struct sand_rmap_obj *o = object;
	int64_t v = o->metric;

	if (m->op == '+')
		v += m->value;
	else if (m->op == '-')
		v -= m->value;
	else
		v = m->value;
	if (v < 0)
		v = 0;
	if (v > SAND_METRIC_MAX)
		v = SAND_METRIC_MAX;
	o->metric = v;
	return RMAP_OKAY;
}

static const struct route_map_rule_cmd route_set_metric_cmd = {
	"metric",
	route_set_metric,
	route_set_metric_compile,
	route_set_metric_free,
};

/* ------------------------------------------------------------------ */

void sand_routemap_init(void)
{
	route_map_init();

	route_map_add_hook(sand_redist_rmap_update);
	route_map_delete_hook(sand_redist_rmap_update);
	route_map_event_hook(sand_redist_rmap_update);

	route_map_match_ip_address_hook(generic_match_add);
	route_map_no_match_ip_address_hook(generic_match_delete);
	route_map_match_ip_address_prefix_list_hook(generic_match_add);
	route_map_no_match_ip_address_prefix_list_hook(generic_match_delete);
	route_map_match_ipv6_address_hook(generic_match_add);
	route_map_no_match_ipv6_address_hook(generic_match_delete);
	route_map_match_ipv6_address_prefix_list_hook(generic_match_add);
	route_map_no_match_ipv6_address_prefix_list_hook(generic_match_delete);
	route_map_match_metric_hook(generic_match_add);
	route_map_no_match_metric_hook(generic_match_delete);
	route_map_match_tag_hook(generic_match_add);
	route_map_no_match_tag_hook(generic_match_delete);
	route_map_set_metric_hook(generic_set_add);
	route_map_no_set_metric_hook(generic_set_delete);

	route_map_install_match(&route_match_ip_address_cmd);
	route_map_install_match(&route_match_ip_address_plist_cmd);
	route_map_install_match(&route_match_ipv6_address_cmd);
	route_map_install_match(&route_match_ipv6_address_plist_cmd);
	route_map_install_match(&route_match_metric_cmd);
	route_map_install_match(&route_match_tag_cmd);
	route_map_install_set(&route_set_metric_cmd);

	/* access-lists and prefix-lists changes re-evaluate route-maps */
	access_list_add_hook(sand_redist_filter_update);
	access_list_delete_hook(sand_redist_filter_update);
	prefix_list_add_hook(sand_redist_plist_update);
	prefix_list_delete_hook(sand_redist_plist_update);
}
