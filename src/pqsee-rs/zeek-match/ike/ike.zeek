# Prints one JSON line for each IKE_SA_INIT message that Corelight's zeek-spicy-ipsec reads.
# Run it with the compiled package and the scripts of its folder `analyzer`.

module IkeMatch;

type Message: record {
	at: time;
	proposals: vector of count &default=vector();
	# type, number, key length
	transforms: vector of string &default=vector();
	share: string &default="";
	notifies: vector of count &default=vector();
};

global open: table[string, bool] of Message;

function current(c: connection, is_orig: bool): Message
	{
	# What is left of a message that did not parse is of an earlier packet.
	if ( [c$uid, is_orig] !in open || open[c$uid, is_orig]$at != network_time() )
		open[c$uid, is_orig] = Message($at=network_time());
	return open[c$uid, is_orig];
	}

event IPSEC::ike_data_attribute(c: connection, is_orig: bool, msg: IPSEC::IKE_SA_Transform_Attribute_Msg)
	{
	local m = current(c, is_orig);
	m$transforms += fmt("attribute %d %s", msg$attribute_type, bytestring_to_hexstr(msg$attribute_val));
	}

event IPSEC::ikev2_sa_transform(c: connection, is_orig: bool, msg: IPSEC::IKE_SA_Transform_Msg)
	{
	local m = current(c, is_orig);
	m$transforms += fmt("transform %d %d", msg$transform_type, msg$transform_id);
	}

event IPSEC::ikev2_sa_proposal(c: connection, is_orig: bool, msg: IPSEC::IKE_SA_Proposal_Msg)
	{
	local m = current(c, is_orig);
	m$proposals += msg$protocol_id;
	m$transforms += "end";
	}

event IPSEC::ikev2_ke_payload(c: connection, is_orig: bool, msg: IPSEC::IKE_KE_Msg)
	{
	local m = current(c, is_orig);
	m$share = fmt("%d %d", msg$dh_group, |msg$key_exchange_data|);
	}

event IPSEC::ikev2_notify_payload(c: connection, is_orig: bool, msg: IPSEC::IKE_NOTIFY_Msg)
	{
	local m = current(c, is_orig);
	m$notifies += msg$notify_msg_type;
	}

event IPSEC::ike_message(c: connection, is_orig: bool, msg: IPSEC::IKEMsg)
	{
	local m = current(c, is_orig);
	delete open[c$uid, is_orig];
	if ( msg$maj_ver != 2 || msg$exchange_type != 34 || msg$message_id != 0 )
		return;
	local from_h = is_orig ? c$id$orig_h : c$id$resp_h;
	local from_p = is_orig ? c$id$orig_p : c$id$resp_p;
	local to_h = is_orig ? c$id$resp_h : c$id$orig_h;
	local to_p = is_orig ? c$id$resp_p : c$id$orig_p;
	print to_json([$ts=network_time(), $src=from_h, $sport=port_to_count(from_p), $dst=to_h, $dport=port_to_count(to_p),
	    $spi=bytestring_to_hexstr(msg$initiator_spi), $response=msg$flag_r, $initiator=msg$flag_i, $proposals=m$proposals,
	    $transforms=m$transforms, $share=m$share, $notifies=m$notifies]);
	}
