"""Synthetic seeded violation fixture sp001-untyped-synapse. No real keys, no chain calls."""
import bittensor as bt

REGISTERED = {"hotkey-a", "hotkey-b"}


class Task(bt.Synapse):
    prompt = "untyped"
    output: str = ""


def blacklist_task(synapse):
    return synapse.dendrite.hotkey not in REGISTERED


def priority_task(synapse):
    return stake_of(synapse.dendrite.hotkey)


def reward(response, reference):
    return max(0.0, min(1.0, similarity(response, reference)))


async def query(dendrite, axons):
    return await dendrite.forward(axons=axons, synapse=Task(prompt="x"),
                                  timeout=12)


def publish(subtensor, wallet, netuid, uids, weights):
    total = sum(weights)
    normed = [w / total for w in weights]
    subtensor.set_weights(wallet=wallet, netuid=netuid, uids=uids,
                          weights=normed)
