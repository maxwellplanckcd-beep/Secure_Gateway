/* Prints "struct size" for every kernel struct that internal/dataplane/xfrm mirrors, and
 * "struct.field offset" for the fields that are easy to get wrong. TestStructSizes builds and
 * runs it. By hand: cc -o /tmp/xfrm_sizes lab/tools/xfrm_sizes.c && /tmp/xfrm_sizes */
#include <linux/udp.h>
#include <linux/xfrm.h>
#include <stddef.h>
#include <stdio.h>

#define SIZE(t) printf(#t " %zu\n", sizeof(struct t))
#define OFF(t, f) printf(#t "." #f " %zu\n", offsetof(struct t, f))
#define NUM(n) printf(#n " %d\n", (int)n)

int main(void)
{
	SIZE(xfrm_selector);
	SIZE(xfrm_id);
	SIZE(xfrm_lifetime_cfg);
	SIZE(xfrm_lifetime_cur);
	SIZE(xfrm_stats);
	SIZE(xfrm_usersa_info);
	SIZE(xfrm_usersa_id);
	SIZE(xfrm_userpolicy_info);
	SIZE(xfrm_userpolicy_id);
	SIZE(xfrm_user_tmpl);
	SIZE(xfrm_encap_tmpl);
	SIZE(xfrm_user_expire);
	SIZE(xfrm_user_mapping);
	SIZE(xfrm_algo_aead);
	SIZE(xfrm_algo);
	SIZE(xfrm_algo_auth);
	SIZE(xfrm_replay_state);
	SIZE(xfrm_replay_state_esn);
	SIZE(xfrm_usersa_flush);
	OFF(xfrm_selector, ifindex);
	OFF(xfrm_usersa_info, reqid);
	OFF(xfrm_usersa_info, flags);
	OFF(xfrm_userpolicy_info, dir);
	OFF(xfrm_user_tmpl, saddr);
	OFF(xfrm_user_tmpl, aalgos);
	OFF(xfrm_encap_tmpl, encap_oa);
	OFF(xfrm_user_expire, hard);
	OFF(xfrm_user_mapping, new_sport);
	NUM(XFRM_MSG_NEWSA);
	NUM(XFRM_MSG_DELSA);
	NUM(XFRM_MSG_GETSA);
	NUM(XFRM_MSG_DELPOLICY);
	NUM(XFRM_MSG_EXPIRE);
	NUM(XFRM_MSG_UPDPOLICY);
	NUM(XFRM_MSG_UPDSA);
	NUM(XFRM_MSG_FLUSHSA);
	NUM(XFRM_MSG_FLUSHPOLICY);
	NUM(XFRM_MSG_MAPPING);
	NUM(XFRMA_ALG_CRYPT);
	NUM(XFRMA_ENCAP);
	NUM(XFRMA_TMPL);
	NUM(XFRMA_REPLAY_VAL);
	NUM(XFRMA_LASTUSED);
	NUM(XFRMA_ALG_AEAD);
	NUM(XFRMA_ALG_AUTH_TRUNC);
	NUM(XFRMA_REPLAY_ESN_VAL);
	NUM(XFRMNLGRP_EXPIRE);
	NUM(XFRMNLGRP_MAPPING);
	NUM(UDP_ENCAP);
	NUM(UDP_ENCAP_ESPINUDP);
	return 0;
}
